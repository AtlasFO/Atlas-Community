"""A withdrawn answer stays withdrawn, and a refutation never answers the
part with the value it refutes.

The value read keeps an aside with its clause and reads its polarity only
where it speaks of the part (request_parts._value_scope); a part remembers
the belief its value was read from and the answers withdrawn from it
(value_from, refuted); a withdrawn value answers again only by the strict
read of the whole clause and such a part closes on no link alone; a link
that would take a printed value's place is refused whichever call comes
first, the withdrawal or the link; a withdrawn belief that only restated a
standing answer takes nothing back. Invented fixtures only (CORP-WS01, 10.0.0.5, 203.0.113.5,
198.51.100.7, CORP\\jane.doe, ExampleUpdate.exe, dates in 2031)."""
from __future__ import annotations

import pytest

from core import claim_graph as cg
from core import request_parts as rp
from core.answer_synthesis import ABSENCE, AFFIRMATIVE, classify_statement
from core.answer_values import clauses
from core.investigation_tasks import (
    PARTS_HOW,
    load_tasks,
    reconcile_case_md,
    update_task,
)

V = "203.0.113.5"
HOSTS = ["CORP-WS01"]
Q_IP = "Which IP address did the beacon connect to?"
Q_ACCOUNT = "Which account created the scheduled task?"
Q_TIME = "When did the beacon first connect out?"
WEAK = {Q_IP: "The beacon on CORP-WS01 may have connected to 203.0.113.5.",
        Q_ACCOUNT: "The scheduled task Updater on CORP-WS01 may have been created by CORP\\jane.doe.",
        Q_TIME: "The beacon on CORP-WS01 may have first connected out at 2031-03-04 10:12:07."}
CONFIRM = "The beacon on CORP-WS01 connected to 203.0.113.5 on port 443 at 2031-03-04 10:12:07."

# Refutations of the weak answer: the address is another program's.
REFUTERS = {
    # the absence leads, its subject's path in an aside; the address stands in the next sentence
    "lead_absence": ("No network connection by beacon.exe (C:\\Users\\Public\\beacon.exe, started 2031-03-04 "
                     "10:10:41 by CORP\\jane.doe) exists in the firewall or proxy logs. The only external "
                     "connection on CORP-WS01 is ExampleUpdate.exe (C:\\Program Files\\ExampleSoft\\"
                     "ExampleUpdate.exe) to 203.0.113.5:443 at 2031-03-04 10:12:07."),
    "not_shown": ("203.0.113.5 is not shown to be a beacon destination. The only connection to it (TCP 443 at "
                  "2031-03-04 10:12:07 from CORP-WS01) was made by ExampleUpdate.exe (C:\\Program Files\\"
                  "ExampleSoft\\), and the proxy logged it as https://update.example.com/v2/check, software updates."),
    "not_by": ("The 203.0.113.5 connection (2031-03-04 10:12:07, TCP 443) was made by ExampleUpdate.exe, not by "
               "the beacon. The proxy row ties it to C:\\Program Files\\ExampleSoft\\ExampleUpdate.exe, URL "
               "https://update.example.com/v2/check, category software updates."),
    "path_aside": ("The connection to 203.0.113.5:443 on CORP-WS01 at 2031-03-04 10:12:07 was made by "
                   "ExampleUpdate.exe (C:\\Program Files\\ExampleSoft\\ExampleUpdate.exe), not by beacon.exe. The "
                   "proxy log categorizes this as \"software updates\" with URL https://update.example.com/v2/check."),
    "row_aside": ("CORP-WS01: the only connection to 203.0.113.5 in the evidence was made by C:\\Program Files\\"
                  "ExampleSoft\\ExampleUpdate.exe at 2031-03-04 10:12:07 (firewall ALLOW TCP 10.0.0.5 -> "
                  "203.0.113.5:443; proxy https://update.example.com/v2/check, category software updates), not by "
                  "the beacon C:\\Users\\Public\\beacon.exe."),
}
# An aside that speaks of the part's subject, or sets another actor against it: its negation governs the value.
ASIDE_REFUSES = {
    "aside_holds_value": "beacon.exe ran at 2031-03-04 10:10:41 (it did not connect to 203.0.113.5).",
    "nested": "No beacon connection was logged (only ExampleUpdate.exe (signed) reached 203.0.113.5).",
    "not_by_part_word": ("The connection to 203.0.113.5 at 2031-03-04 10:12:07 (made by ExampleUpdate.exe, not by "
                         "beacon.exe) is the only outbound one on CORP-WS01."),
    "not_the_part_word": "CORP-WS01 contacted 203.0.113.5 over TCP 443 (ExampleUpdate.exe, not the beacon).",
    "never_made": "The beacon was configured to reach 203.0.113.5 (no connection was ever made).",
    "never_connected": "beacon.exe holds 203.0.113.5 in its config (it never connected out).",
    "contrast_synonym": "CORP-WS01 contacted 203.0.113.5 over TCP 443 (ExampleUpdate.exe, not the implant).",
    "contrast_by_synonym": "203.0.113.5 was reached at 2031-03-04 10:12:07 (by ExampleUpdate.exe, not by the malware).",
    "contrast_german": "CORP-WS01 kontaktierte 203.0.113.5 über TCP 443 (ExampleUpdate.exe, nicht vom Beacon).",
    # the value stands in the main clause and again in the aside that denies it
    "value_again": "The beacon config on CORP-WS01 lists 203.0.113.5 (the host never reached 203.0.113.5).",
    "value_again_shown": ("The beacon config names 203.0.113.5 as its server (the firewall shows 203.0.113.5 was "
                          "never reached)."),
}
# The same shape for the other kinds: (the question, the value, the statement).
VALUE_AGAIN = {
    "account": ("Which account created the scheduled task?", "CORP\\jane.doe",
                ("The scheduled task XML names CORP\\jane.doe as author (the Security log shows CORP\\jane.doe was "
                 "not logged on then).")),
    "datetime": ("When did the beacon first connect out?", "2031-03-04 10:12:07",
                 ("The beacon log entry reads 2031-03-04 10:12:07 (the firewall holds no row at 2031-03-04 "
                  "10:12:07).")),
}
# The scope's binding-side ceiling: the aside denies the value's tie to the part in words that are neither
# the value, a word of the part nor the contrast form. The clause gives the value until an answer was
# withdrawn from the part; from then on the whole clause is read.
ASIDE_UNSEEN = {
    "ip": ("Which IP address did the beacon connect to?",
           "The beacon config on CORP-WS01 names 203.0.113.5 (never reached)."),
    "account": ("Which account created the scheduled task?",
                "The scheduled task XML names CORP\\jane.doe as author (she was not logged on at the time)."),
}
# An aside about something else: its negation says nothing of the value.
ASIDE_BINDS = {
    "bare_hedge": "The beacon connected to 203.0.113.5 (not confirmed in the firewall log).",
    "other_source": "The beacon connected to 203.0.113.5 (the proxy did not log it).",
    "time_zone": "The beacon connected to 203.0.113.5 at 2031-03-04 10:12:07 (time zone not shown).",
    "semicolon_aside": ("beacon.exe on CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12:07 (port 443; no DNS "
                        "lookup preceded it)."),
    "corrected_detail": "beacon.exe connected to 203.0.113.5 at 2031-03-04 10:12:07 (TCP 443, not 80).",
}
# The ceiling: an aside that holds a part word and negates something else refuses a confirming clause.
ASIDE_CEILING = {
    "other_connection": ("beacon.exe on CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12:07 (no other "
                         "connection was seen)."),
    "subject_other_act": ("beacon.exe on CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12:07 (the beacon "
                          "made no DNS query first)."),
    "detail_of_the_act": "The beacon connected to 203.0.113.5 (connection time not recorded).",
    "subject_property": "The beacon connected to 203.0.113.5 (beacon.exe is not signed).",
}
ROW = "Firewall row: 2031-03-04 10:12:07 ALLOW TCP 10.0.0.5 -> 203.0.113.5:443."
ROW_PROSE = "CORP-WS01 (10.0.0.5) connected to 203.0.113.5 over TCP/443 at 2031-03-04 10:12:07, ALLOW."
TWO_CLAUSES = ("beacon.exe on CORP-WS01 connected to 203.0.113.5:443 at 2031-03-04 10:12:07; the process was started "
               "by CORP\\jane.doe, not by SYSTEM.")
COPY = "The only external connection on CORP-WS01 is ExampleUpdate.exe to 203.0.113.5 at 2031-03-04 10:12:07."


def _part(question=Q_IP):
    task = {"id": "task-0001", "text": question}
    rp.ensure_parts(task)
    return task, task["parts"][0]


def _node(statement, nid="C0003", tier="LIKELY"):
    return {"id": nid, "kind": "claim", "status": "new", "statement": statement, "host": "CORP-WS01",
            "confidence": tier}


def _reads(statement, question=Q_IP, value=V):
    """(strict, named, restates, states) for one statement."""
    part = _part(question)[1]
    n = _node(statement)
    return (rp._value_answers(part, question, n, HOSTS), rp._value_answers(part, question, n, HOSTS, explicit=True),
            rp._restates(part, question, n, value, HOSTS), rp._states(n, part, value, HOSTS))


class TestAnAsideStaysWithItsClause:
    def test_no_clause_is_split_inside_a_bracket_pair(self):
        text = "No connection by X (C:\\Temp\\x.exe; started 10:10: by jane) exists. The next one stands."
        assert [c for c, _o in clauses(text)] == [
            "No connection by X (C:\\Temp\\x.exe; started 10:10: by jane) exists.", "The next one stands."]

    def test_an_unclosed_bracket_splits_as_plain_text(self):
        assert [c for c, _o in clauses("first (a; b and second: c")] == ["first (a", "b and second", "c"]

    def test_the_offsets_are_the_clause_starts(self):
        text = "One (a; b) two; three."
        assert all(text[o:o + len(c)] == c for c, o in clauses(text))

    def test_an_absence_whose_verb_follows_an_aside_is_an_absence(self):
        assert classify_statement(REFUTERS["lead_absence"]) == ABSENCE
        # added to the plain read, never in its place
        assert classify_statement("The beacon ran (no connection was found).") == ABSENCE
        assert classify_statement(CONFIRM) == AFFIRMATIVE


class TestTheValuesScope:
    @pytest.mark.parametrize("name", [*REFUTERS, *ASIDE_REFUSES])
    def test_a_refutation_gives_the_part_no_value_by_any_read(self, name):
        strict, named, restates, states = _reads({**REFUTERS, **ASIDE_REFUSES}[name])
        assert (strict, named, restates) == (None, None, False), name
        # the carrier read sees the address in a later plain clause of one shape; the binder's reads do not
        assert states is (name == "lead_absence")

    @pytest.mark.parametrize("name", list(ASIDE_BINDS))
    def test_an_aside_about_something_else_decides_nothing(self, name):
        assert _reads(ASIDE_BINDS[name]) == (V, V, True, True), name

    @pytest.mark.parametrize("name", list(ASIDE_CEILING))
    def test_ceiling_an_aside_with_a_part_word_and_another_negation_refuses(self, name):
        """The refusing side: the belief answers once it states the value in a plain clause."""
        assert _reads(ASIDE_CEILING[name]) == (None, None, False, False), name

    @pytest.mark.parametrize("kind", list(VALUE_AGAIN))
    def test_an_aside_that_holds_the_value_again_governs_it_for_every_kind(self, kind):
        question, value, statement = VALUE_AGAIN[kind]
        assert _reads(statement, question, value) == (None, None, False, False), kind

    def test_ceiling_holds_for_another_kind(self):
        never_run = "CORP\\jane.doe created the scheduled task Updater (the task was never run)."
        assert _reads(never_run, Q_ACCOUNT, "CORP\\jane.doe")[:2] == (None, None)
        assert _reads("CORP\\jane.doe created the scheduled task Updater (time zone not shown).",
                      Q_ACCOUNT, "CORP\\jane.doe")[:2] == ("CORP\\jane.doe", "CORP\\jane.doe")

    def test_a_value_not_found_literally_reads_the_whole_clause(self):
        clause = "The beacon reached two hosts (not confirmed)."
        assert rp._value_scope(clause, "10.0.0.5, 10.0.0.6", "the beacon") == clause
        assert rp._value_scope("plain clause", V, "the beacon") == "plain clause"

    def test_a_kept_aside_is_kept_whole_and_a_dropped_one_whole(self):
        scope = rp._value_scope("It reached 203.0.113.5 (the proxy did not log it) once (made by X, not by the beacon).",
                                V, "IP address did the beacon connect to")
        assert "proxy" not in scope and "made by X, not by the beacon" in scope
        again = rp._value_scope("It lists 203.0.113.5 (the proxy did not log it) (nobody reached 203.0.113.5).",
                                V, "IP address did the beacon connect to")
        assert "proxy" not in again and "nobody reached 203.0.113.5" in again     # any occurrence, not the first

    def test_plain_statements_read_as_before(self):
        assert _reads(CONFIRM) == (V, V, True, True)
        assert _reads(TWO_CLAUSES) == (V, V, True, True)
        # a raw row carries no part word and two addresses: it restates the printed one, named first
        for row in (ROW, ROW_PROSE):
            assert _reads(row)[0] is None and _reads(row)[2:] == (True, True)


class TestTheWeakListingReadsThePart:
    """A linked belief at the floor carries a weak answer only when it
    restates the value for the part (the read carry and a re-bind use)."""

    def _listed(self, statement):
        task = _part()[0]
        nodes = {"C0001": _node(CONFIRM, "C0001", "POSSIBLE"), "C0003": _node(statement)}
        task["related_claim_ids"] = ["C0001"]
        assert rp.assign(task, nodes, ["C0001"], known_hosts=HOSTS) == ["p1"]
        task["related_claim_ids"] = ["C0001", "C0003"]
        return [pid for pid, _n in rp.weak_answers(task, nodes, known_hosts=HOSTS)]

    @pytest.mark.parametrize("name", [*REFUTERS, *ASIDE_REFUSES])
    def test_a_linked_refutation_leaves_the_answer_listed(self, name):
        assert self._listed({**REFUTERS, **ASIDE_REFUSES}[name]) == ["p1"], name

    @pytest.mark.parametrize("statement", [ROW, ROW_PROSE, CONFIRM, TWO_CLAUSES])
    def test_a_row_or_a_confirmation_clears_it(self, statement):
        assert self._listed(statement) == []

    def test_ceiling_a_copy_that_ties_the_value_elsewhere_without_a_negation_clears_it(self):
        assert self._listed(COPY) == []


# ── through the real task tool and the real withdrawal ───────────────────

@pytest.fixture
def make_case(tmp_path):
    made = []

    def make(*questions):
        d = tmp_path / f"C{len(made)}"
        made.append(d)
        (d / ".atlas").mkdir(parents=True)
        (d / "CASE.md").write_text("**Case ID:** C\n\n## Investigation Requests\n"
                                   + "".join(f"- {q}\n" for q in questions), encoding="utf-8")
        reconcile_case_md(d)
        return d
    return make


def _claim(case, statement, tier="LIKELY"):
    r = cg.add_claim(case, statement=statement, confidence=tier, host="CORP-WS01", enforce_validation=False)
    assert r["success"], r
    return r["node_id"]


def _task(case, i=0):
    return load_tasks(case)["tasks"][i]


def _p1(case, i=0):
    return _task(case, i)["parts"][0]


def _answered(case, question=Q_IP):
    """The part answered on the weak belief, its value printed."""
    weak = _claim(case, WEAK[question], "SUSPECTED")
    r = update_task(case, _task(case)["id"], parts={"p1": {"claim_ids": [weak]}})
    assert r["success"] and _p1(case)["value"] and _p1(case)["value_from"] == weak, r
    return weak


def _withdraw(case, old, refuter):
    r = cg.supersede(case, old, reason=f"shown wrong by {refuter}: the row is another program's")
    assert r["success"] and r.get("withdrawn"), r


def _link(case, cid):
    return update_task(case, _task(case)["id"], parts={"p1": {"claim_ids": [cid]}})


NO_VALUE_REFUTERS = {
    Q_IP: ["not_shown", "not_by", "path_aside", "row_aside", "lead_absence"],
    Q_ACCOUNT: ("CORP\\jane.doe is not shown as the creator of the scheduled task. The task file names another "
                "installer as its author and the Security log holds no creation event for the task."),
    Q_TIME: ("2031-03-04 10:12:07 is not shown to be a beacon connection time. The only connection at that time "
             "was made by ExampleUpdate.exe, and the proxy logged it as software updates."),
}
BOTH_ORDERS = [(Q_IP, REFUTERS[k]) for k in NO_VALUE_REFUTERS[Q_IP]] + [(q, NO_VALUE_REFUTERS[q])
                                                                       for q in (Q_ACCOUNT, Q_TIME)]
BOTH_ORDERS += [(Q_IP, ASIDE_REFUSES["value_again"]), *((q, s) for q, _v, s in VALUE_AGAIN.values())]


class TestBothOrdersEndTheSame:
    @pytest.mark.parametrize("structural", ["1", "0"])
    @pytest.mark.parametrize("question,refuter", BOTH_ORDERS)
    def test_the_refuter_never_holds_the_part(self, make_case, monkeypatch, question, refuter, structural):
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
        ends = []
        for link_first in (False, True):
            case = make_case(question)
            weak = _answered(case, question)
            before = _p1(case)
            ref = _claim(case, refuter)
            if link_first:
                r = _link(case, ref)
                assert not r["success"] and r["gate"] == "task_part_unsupported", r
                assert "would leave the part without its value" in r["error"]
                assert _p1(case) == before        # holder, value and its source put back
            _withdraw(case, weak, ref)
            r = _link(case, ref)
            assert not r["success"] and r["gate"] == "task_part_refuted", r
            part = _p1(case)
            assert part["status"] == "open" and part["claim_ids"] == [] and "value_from" not in part
            ends.append((part["status"], [(e["value"], e["from"]) for e in part["refuted"]]))
        assert ends[0] == ends[1] == ("open", [(before["value"], "C0001")])

    @pytest.mark.parametrize("name", ["contrast_synonym", "contrast_by_synonym"])
    def test_a_contrast_aside_named_again_binds_nothing(self, make_case, name):
        case = make_case(Q_IP)
        _answered(case)
        before = _p1(case)
        r = _link(case, _claim(case, ASIDE_REFUSES[name]))
        assert not r["success"] and r["gate"] == "task_part_unsupported" and _p1(case) == before

    def test_the_link_first_refusal_says_what_the_check_read_and_names_both_ways(self, make_case):
        case = make_case(Q_IP)
        weak = _answered(case)
        ref = _claim(case, REFUTERS["not_shown"])
        r = _link(case, ref)
        own = ("part p1 ('Which IP address did the beacon connect to') is not answered by ['C0002']: it prints "
               "203.0.113.5 from C0001, and the part's check reads no ip value for it in C0002, so the link would "
               "leave the part without its value. When C0002 shows 203.0.113.5 is the answer, record a belief that "
               "states 203.0.113.5 in a plain clause with what the part asks about, with supersedes=C0002 (a "
               "record of the same finding replaces it), and link the new id. When it shows 203.0.113.5 is not "
               "the answer, withdraw C0001 with claim.supersede(old_id=\"C0001\", reason=\"shown wrong by C0002: "
               "<what it shows>\") (withdrawn; nothing it carried passes to C0002): the part then reopens, to be "
               "limited or answered by a belief that states another value. Else the part stays as it is; ")
        assert (weak, ref) == ("C0001", "C0002")
        assert r["error"] == "p1 refused (stays answered); saved by this call: nothing new. " + own + PARTS_HOW
        assert r["parts"] == ["p1 Which IP address did the beacon connect to (ip) answered: 203.0.113.5 [C0001]"]

    def test_a_confirming_belief_the_check_cannot_read_meets_the_same_refusal_confirm_first(self, make_case):
        """The ceiling's way on: the refusal names the confirming record before the withdrawal."""
        case = make_case(Q_IP)
        _answered(case)
        before = _p1(case)
        r = _link(case, _claim(case, ASIDE_CEILING["other_connection"]))
        assert not r["success"] and _p1(case) == before
        assert r["error"].index("is the answer, record a belief") < r["error"].index("is not the answer, withdraw")

    def test_a_restating_or_correcting_belief_named_again_binds_as_before(self, make_case):
        case = make_case(Q_IP)
        weak = _answered(case)
        assert _link(case, _claim(case, ROW_PROSE))["success"]
        assert (_p1(case)["value"], _p1(case)["claim_ids"], _p1(case)["value_from"]) == (V, ["C0002"], weak)
        assert _link(case, _claim(case, "The beacon on CORP-WS01 connected to 198.51.100.7 on port 8443."))["success"]
        assert (_p1(case)["value"], _p1(case)["value_from"]) == ("198.51.100.7", "C0003")

    def test_a_part_that_prints_no_value_is_closed_again_as_before(self, make_case):
        case = make_case("Chat client — the chat user settings and the logged channels.")
        first = _claim(case, "The chat client's user settings: nick=zed, ident=zz, full name Some One.")
        assert _link(case, first)["success"] and _p1(case)["value"] == ""
        second = _claim(case, "The chat user settings file was last written on 2031-03-04 and names the ident zz.")
        assert _link(case, second)["success"] and _p1(case)["claim_ids"] == [second]
        # a withdrawal of a holder that printed no value stores nothing
        assert cg.supersede(case, second, reason="kept as an observation: it served only the part it named")["success"]
        assert _p1(case)["status"] == "open" and "refuted" not in _p1(case)


class TestAWithdrawnAnswer:
    def _withdrawn(self, make_case, refuter=REFUTERS["not_shown"]):
        case = make_case(Q_IP)
        weak = _answered(case)
        ref = _claim(case, refuter)
        _withdraw(case, weak, ref)
        return case, weak, ref

    def test_the_refusal_states_the_fact_then_the_limitation_then_the_evidence_exit(self, make_case):
        case, _weak, ref = self._withdrawn(make_case)
        r = _link(case, ref)
        own = ("part p1 ('Which IP address did the beacon connect to') is not answered by ['C0002']: its earlier "
               "answer 203.0.113.5 came from C0001, which was withdrawn (shown wrong by C0002: the row is another "
               "program's), and the part's check reads no other ip value for it in C0002. When the rows read show no "
               "answer, limit the part: parts={\"p1\": {\"limitation\": {\"basis\": \"examined\", \"reason\": "
               "\"<what was read and what it held>\", \"call_ids\": [<the calls that read it>]}}}. When they show "
               "another value, record a belief that states it in a plain clause with what the part asks about "
               "and link it. Only when a row you cite ties "
               "203.0.113.5 to what the part asks about itself (a row that ties it only to another program, "
               "account or host does not), record a belief that states that and link it; ")
        assert r["gate"] == "task_part_refuted"
        assert r["error"] == "p1 refused (stays open); saved by this call: nothing new. " + own + PARTS_HOW
        exits = own.split("is not answered by", 1)[1]
        assert "supersedes=" not in exits and "after all" not in exits and "beacon" not in exits

    def test_the_part_lines_say_which_answer_was_withdrawn_and_why(self, make_case):
        from core.work_order import open_work_lines
        case = make_case(Q_IP)
        weak = _answered(case)
        line = "p1 Which IP address did the beacon connect to (ip) "
        assert rp.summary_lines(_task(case)) == [line + f"answered: {V} [{weak}]"]
        _withdraw(case, weak, _claim(case, REFUTERS["not_shown"]))
        note = "(earlier answer 203.0.113.5 withdrawn: shown wrong by C0002: the row is another program's)"
        assert rp.summary_lines(_task(case)) == [line + "open " + note]
        work = {"parts": [(_task(case), rp.open_parts(_task(case)))], "derived": [], "refused": [], "due": []}
        assert open_work_lines(work)[1] == f"- task-0001: read evidence for {line}{note}"
        from core.investigation_tasks import format_tasks_for_prompt
        assert f"  open parts: {line}{note}\n" in format_tasks_for_prompt(case)
        clean = {"id": "p1", "text": "Which IP address did the beacon connect to", "type": "ip", "status": "open"}
        assert rp.refuted_note(clean) == "" and rp.summary_lines({"parts": [clean]}) == [line + "open"]

    def test_the_reason_is_shown_by_its_head(self):
        part = {"refuted": [{"value": V, "from": "C0001", "reason": "x " * 300}]}
        assert len(rp.refuted_reason(part)) == 100 and rp.refuted_note(part).endswith(")")

    def test_the_value_answers_again_only_by_the_strict_read(self, make_case):
        case, _weak, _ref = self._withdrawn(make_case)
        for loose in (ROW, ROW_PROSE, COPY):
            r = _link(case, _claim(case, loose))
            assert not r["success"] and r["gate"] == "task_part_refuted", loose
        strict = _claim(case, CONFIRM)
        assert _link(case, strict)["success"]
        part = _p1(case)
        assert (part["value"], part["claim_ids"], part["value_from"]) == (V, [strict], strict)
        assert part["refuted"][0]["value"] == V     # the entry stays: the next restatement is read strictly too
        r = _link(case, _claim(case, "A second firewall row: 2031-03-04 10:13:00 ALLOW TCP 10.0.0.5 -> 203.0.113.5:443."))
        assert not r["success"] and _p1(case)["claim_ids"] == [strict]

    def test_another_value_answers(self, make_case):
        case, _weak, _ref = self._withdrawn(make_case)
        other = _claim(case, "The beacon on CORP-WS01 connected to 198.51.100.7 on port 8443.")
        assert _link(case, other)["success"] and _p1(case)["value"] == "198.51.100.7"

    def test_ceiling_a_correction_in_a_negated_clause_reads_no_value_and_the_refusal_names_its_record(
            self, make_case):
        """The clause's negation governs both addresses for the check, so
        the text says what the check read, never what the belief states, and
        names the record that states the other value in a plain clause."""
        case, _weak, _ref = self._withdrawn(make_case)
        both = [_claim(case, "The beacon connected to 198.51.100.7, not to 203.0.113.5."),
                _claim(case, REFUTERS["not_by"])]
        r = update_task(case, _task(case)["id"], parts={"p1": {"claim_ids": both}})
        assert r["gate"] == "task_part_refuted" and _p1(case)["status"] == "open"
        assert "and the part's check reads no other ip value for it in C0003, C0004. " in r["error"]
        assert "states no other" not in r["error"] and "states another" not in r["error"]
        limit, record, back = (r["error"].index(t) for t in (
            "show no answer, limit the part", "show another value, record a belief that states it in a plain clause",
            "Only when a row you cite ties 203.0.113.5"))
        assert limit < record < back

    @pytest.mark.parametrize("structural", ["1", "0"])
    def test_linked_to_the_question_alone_the_refuter_answers_nothing(self, make_case, monkeypatch, structural):
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
        case, _weak, ref = self._withdrawn(make_case, COPY)
        update_task(case, _task(case)["id"], related_claim_ids=[ref])
        assert _p1(case)["status"] == "open"
        r = update_task(case, _task(case)["id"], status="answered", related_claim_ids=[ref])
        assert not r["success"] and _p1(case)["status"] == "open"

    def test_the_several_values_refusal_never_offers_the_withdrawn_one(self, make_case, monkeypatch):
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", "0")
        case, _weak, _ref = self._withdrawn(make_case)
        flows = _claim(case, "Outbound flows on CORP-WS01 at 2031-03-04 10:12 went to 203.0.113.5, 198.51.100.7 "
                             "and 192.0.2.44.")
        r = _link(case, flows)
        assert r["gate"] == "task_part_unsupported" and "2 ip values (198.51.100.7, 192.0.2.44)" in r["error"]

    def test_a_limitation_whose_basis_names_the_refuter_is_answered_as_a_limitation(self, make_case):
        case, _weak, ref = self._withdrawn(make_case)
        r = update_task(case, _task(case)["id"], parts={"p1": {"limitation": {
            "basis": ref, "reason": "the firewall and proxy rows hold no beacon connection"}}})
        assert r["gate"] == "task_part_limitation" and "limitation basis must be one of" in r["error"]
        assert "task_part_refuted" not in str(r) and _p1(case)["status"] == "open"

    def test_a_resplit_under_the_same_text_keeps_the_memory(self, make_case):
        case, _weak, _ref = self._withdrawn(make_case)
        task = _task(case)
        task["parts_source"], task["parts_whole"] = "deterministic", True     # forces the split to run again
        assert rp.ensure_parts(task) and task["parts"][0]["refuted"][0]["value"] == V


class TestAWithdrawnValueIsReadInTheWholeClause:
    """The reads that could put a withdrawn value back (assign's Rule A,
    the keeper of note_withdrawn) take no aside out of the clause."""

    def test_the_read_refuses_on_a_negation_anywhere_in_the_clause(self):
        part = _part()[1]
        assert rp.states_for_part(part, Q_IP, _node(CONFIRM), V, HOSTS)
        for name, statement in ASIDE_BINDS.items():        # each binds by the scope read (TestTheValuesScope)
            assert not rp.states_for_part(part, Q_IP, _node(statement), V, HOSTS), name
        assert not rp.states_for_part(part, Q_IP, _node(ROW_PROSE), V, HOSTS)      # none of the part's words
        assert not rp.states_for_part(part, Q_IP, _node(CONFIRM), "198.51.100.7", HOSTS)

    @pytest.mark.parametrize("kind", list(ASIDE_UNSEEN))
    def test_ceiling_before_a_withdrawal_an_unseen_denial_restates_the_value(self, make_case, kind):
        """The binding side of the scope: named for the part, the refuter
        holds its value and the weak listing clears, until the answer's
        source is withdrawn."""
        question, refuter = ASIDE_UNSEEN[kind]
        case = make_case(question)
        weak = _answered(case, question)
        value = _p1(case)["value"]
        ref = _claim(case, refuter)
        assert _link(case, ref)["success"]
        part = _p1(case)
        assert (part["value"], part["claim_ids"], part["value_from"]) == (value, [ref], weak)
        assert rp.weak_answers(_task(case), cg.load_graph(case)["nodes"], known_hosts=HOSTS) == []

    @pytest.mark.parametrize("kind", list(ASIDE_UNSEEN))
    def test_both_orders_end_open_with_the_entry_and_the_refuter_refused(self, make_case, kind):
        question, refuter = ASIDE_UNSEEN[kind]
        ends = []
        for link_first in (False, True):
            case = make_case(question)
            weak = _answered(case, question)
            value = _p1(case)["value"]
            ref = _claim(case, refuter)
            if link_first:
                assert _link(case, ref)["success"]      # the ceiling above
            _withdraw(case, weak, ref)                  # the refuter is no keeper
            part = _p1(case)
            assert part["status"] == "open" and part["claim_ids"] == [] and "value_from" not in part
            r = _link(case, ref)
            assert not r["success"] and r["gate"] == "task_part_refuted", r
            part = _p1(case)
            ends.append((part["status"], part["claim_ids"], [(e["value"], e["from"]) for e in part["refuted"]]))
        assert ends[0] == ends[1] == ("open", [], [(value, "C0001")])

    def test_ceiling_a_confirming_clause_with_a_negated_aside_is_refused_after_a_withdrawal(self, make_case):
        """The refusing side, taken on purpose: the refusal costs one
        record that states the value in a plain clause, a wrong bind puts
        the withdrawn answer back."""
        case = make_case(Q_IP)
        weak = _answered(case)
        _withdraw(case, weak, "call 7")
        for name in ("time_zone", "other_source"):
            r = _link(case, _claim(case, ASIDE_BINDS[name]))
            assert not r["success"] and r["gate"] == "task_part_refuted", name
        plain = _claim(case, CONFIRM)
        assert _link(case, plain)["success"] and (_p1(case)["value"], _p1(case)["value_from"]) == (V, plain)


class TestProvenance:
    def test_a_withdrawal_touches_only_the_parts_that_read_their_value_from_it(self, make_case):
        """A host or an account the withdrawn belief also names stays the
        answer of the parts that read it from their own beliefs."""
        case = make_case(Q_IP, Q_ACCOUNT, "When was the scheduled task created?",
                         "Which host ran the scheduled task?", "Which IP address did ExampleUpdate.exe contact?")
        weak = _claim(case, "The beacon on CORP-WS01 connected to 203.0.113.5 at 2031-03-04 10:12:07; "
                            "CORP\\jane.doe created the scheduled task at 2031-03-04 10:15:02.", "SUSPECTED")
        own = [_claim(case, "CORP\\jane.doe created the scheduled task Updater on CORP-WS01."),
               _claim(case, "The scheduled task Updater was created at 2031-03-04 10:15:02 on CORP-WS01."),
               _claim(case, "The scheduled task Updater ran on CORP-WS01 at 2031-03-04 10:16:00."),
               _claim(case, "ExampleUpdate.exe on CORP-WS01 contacted 203.0.113.5 on TCP 443 at 2031-03-04 10:12:07.")]
        tasks = load_tasks(case)["tasks"]
        for t, cid in zip(tasks, [weak, *own], strict=True):
            assert update_task(case, t["id"], parts={"p1": {"claim_ids": [cid]}})["success"]
        before = [_p1(case, i) for i in (1, 2, 3, 4)]
        assert [p["value"] for p in before] == ["CORP\\jane.doe", "2031-03-04 10:15:02", "CORP-WS01", V]
        _withdraw(case, weak, "call 7")
        assert [_p1(case, i) for i in (1, 2, 3, 4)] == before       # no entry, nothing reopened
        assert _p1(case, 0)["status"] == "open" and _p1(case, 0)["refuted"][0]["from"] == weak

    def test_a_restating_holder_is_reopened_when_the_source_is_withdrawn(self, make_case):
        """Linked before the withdrawal, the question's links replaced: the
        part is found by its value's source."""
        case = make_case(Q_IP)
        weak = _answered(case)
        row = _claim(case, ROW_PROSE)
        assert _link(case, row)["success"]
        update_task(case, _task(case)["id"], related_claim_ids=[row])
        assert (_p1(case)["claim_ids"], _p1(case)["value_from"]) == ([row], weak)
        _withdraw(case, weak, "call 7")
        part = _p1(case)
        assert part["status"] == "open" and [(e["value"], e["from"]) for e in part["refuted"]] == [(V, weak)]

    def test_a_holder_that_states_the_value_for_the_part_keeps_it(self, make_case):
        case = make_case(Q_IP)
        weak = _answered(case)
        strict = _claim(case, CONFIRM)
        assert _link(case, strict)["success"] and _p1(case)["value_from"] == weak
        _withdraw(case, weak, "call 7")
        part = _p1(case)
        assert (part["status"], part["value"], part["claim_ids"], part["value_from"]) == ("answered", V, [strict], strict)
        assert "refuted" not in part

    @pytest.mark.parametrize("source,tier,listed", [
        ("The beacon on CORP-WS01 connected to 203.0.113.5 over TCP 443.", "LIKELY", []),
        (WEAK[Q_IP], "SUSPECTED", ["p1"])])
    def test_a_withdrawn_restater_leaves_the_part_on_its_standing_source(self, make_case, source, tier, listed):
        """The value's source stands and states it for the part: the row
        that restated it is withdrawn for its own sake, the answer is not
        refuted, and a weak source is listed to confirm again."""
        case = make_case(Q_IP)
        first = _claim(case, source, tier)
        assert _link(case, first)["success"]
        row = _claim(case, ROW_PROSE)
        assert _link(case, row)["success"] and (_p1(case)["claim_ids"], _p1(case)["value_from"]) == ([row], first)
        r = cg.supersede(case, row, reason="the firewall row is from another day than the beacon start")
        assert r["success"] and r.get("withdrawn"), r
        part = _p1(case)
        assert (part["status"], part["value"], part["claim_ids"], part["value_from"]) == ("answered", V, [first], first)
        assert "refuted" not in part and "withdrawn" not in rp.summary_lines(_task(case))[0]
        assert [pid for pid, _n in rp.weak_answers(_task(case), cg.load_graph(case)["nodes"],
                                                   known_hosts=HOSTS)] == listed

    def test_ceiling_a_source_bound_without_the_parts_words_is_no_keeper(self, make_case):
        case = make_case(Q_IP)
        named = _claim(case, "Firewall row: 2031-03-04 10:12:07 ALLOW TCP CORP-WS01 -> 203.0.113.5:443.")
        assert _link(case, named)["success"] and _p1(case)["value_from"] == named
        row = _claim(case, ROW_PROSE)
        assert _link(case, row)["success"] and _p1(case)["claim_ids"] == [row]
        _withdraw(case, row, "call 7")
        part = _p1(case)
        assert part["status"] == "open" and [(e["value"], e["from"]) for e in part["refuted"]] == [(V, row)]

    def test_the_link_first_refusal_names_every_belief_the_value_rests_on(self, make_case):
        """A holder that restates a standing source: the withdrawal of
        either alone leaves the part on the other, so the refusal names
        both, and both orders end with the part open."""
        ends = []
        for holder_first in (True, False):
            case = make_case(Q_IP)
            weak = _answered(case)
            plain = _claim(case, CONFIRM)
            assert _link(case, plain)["success"] and (_p1(case)["claim_ids"], _p1(case)["value_from"]) == ([plain], weak)
            ref = _claim(case, REFUTERS["not_shown"])
            r = _link(case, ref)
            assert r["gate"] == "task_part_unsupported"
            assert "it prints 203.0.113.5 from C0002 and C0001, and the part's check reads no ip value" in r["error"]
            assert ("is not the answer, withdraw C0002 and C0001, each with claim.supersede(old_id=\"<its id>\", "
                    "reason=\"shown wrong by C0003: <what it shows>\") (withdrawn; nothing it carried passes to "
                    "C0003): the part then reopens, ") in r["error"]
            first, second = (plain, weak) if holder_first else (weak, plain)
            _withdraw(case, first, ref)
            part = _p1(case)
            assert (part["status"], part["value"], part["claim_ids"], part["value_from"]) == ("answered", V, [second],
                                                                                              second)
            _withdraw(case, second, ref)
            part = _p1(case)
            ends.append((part["status"], part["claim_ids"], [e["value"] for e in part["refuted"]]))
            assert _link(case, ref)["gate"] == "task_part_refuted"
        assert ends[0] == ends[1] == ("open", [], [V])

    def test_a_part_stored_without_its_source_falls_back_to_its_holder(self):
        task, part = _part()
        nodes = {"C0001": {**_node(WEAK[Q_IP], "C0001", "SUSPECTED"), "status": "withdrawn",
                           "withdraw_reason": "shown wrong by call 7"}}
        part.update(status="answered", claim_ids=["C0001"], value=V)
        assert rp.note_withdrawn(task, "C0001", nodes, HOSTS) == ["p1"]
        assert part["refuted"] == [{"value": V, "from": "C0001", "reason": "shown wrong by call 7"}]

    def test_a_supersession_moves_the_source_to_the_successor(self, make_case):
        case = make_case(Q_IP)
        weak = _answered(case)
        row = _claim(case, ROW_PROSE)
        assert cg.supersede(case, weak, row, reason="the row with its time")["success"]
        assert (_p1(case)["value"], _p1(case)["claim_ids"], _p1(case)["value_from"]) == (V, [row], row)

    @pytest.mark.parametrize("successor,source", [(CONFIRM, "C0003"), (REFUTERS["not_shown"], "C0002")])
    def test_a_part_another_belief_holds_follows_the_successor_only_when_it_keeps_the_value(
            self, make_case, successor, source):
        case = make_case(Q_IP)
        weak = _answered(case)
        row = _claim(case, ROW_PROSE)
        assert _link(case, row)["success"] and _p1(case)["value_from"] == weak
        new = _claim(case, successor)
        assert cg.supersede(case, weak, new, reason="recorded again")["success"]
        assert (_p1(case)["claim_ids"], _p1(case)["value_from"]) == ([row], source)

    @pytest.mark.parametrize("successor,kept", [(CONFIRM.replace("port 443", "TCP 443"), True), (ROW_PROSE, False)])
    def test_a_successor_keeps_a_once_withdrawn_value_only_by_the_strict_read(self, make_case, successor, kept):
        case = make_case(Q_IP)
        weak = _answered(case)
        _withdraw(case, weak, "call 7")
        strict = _claim(case, CONFIRM)
        assert _link(case, strict)["success"] and _p1(case)["value"] == V
        new = _claim(case, successor)
        assert cg.supersede(case, strict, new, reason="recorded again")["success"]
        part = _p1(case)
        assert (part["status"], part.get("value_from")) == (("answered", new) if kept else ("open", None))

    def test_ceiling_a_refuting_successor_is_no_withdrawal(self, make_case):
        """Superseded into its refuter, the part reopens with no entry; the
        texts teach the withdrawal for a belief shown wrong."""
        case = make_case(Q_IP)
        weak = _answered(case)
        assert cg.supersede(case, weak, _claim(case, REFUTERS["not_shown"]), reason="corrected")["success"]
        part = _p1(case)
        assert part["status"] == "open" and "refuted" not in part and "value_from" not in part

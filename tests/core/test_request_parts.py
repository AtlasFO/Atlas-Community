"""Parts of a request: the split, the status a task takes from them, and
how a part is answered, limited or reopened."""
from __future__ import annotations

from typing import ClassVar

import pytest

from core import answer_values as av
from core import request_parts as rp


def _node(nid, statement, kind="claim", status="new", host=""):
    return {"id": nid, "kind": kind, "status": status, "statement": statement, "host": host,
            "confidence": "LIKELY"}


class TestSplit:
    def test_a_baseline_request_lists_its_parts_with_their_kinds(self):
        parts = rp.split_request("Device and system baseline — image integrity, operating system, install date, "
                                 "timezone, registered owner, computer name, primary domain, last shutdown, accounts.")
        assert [(p["text"], p["type"]) for p in parts] == [
            ("image integrity", "name"), ("operating system", "os"), ("install date", "datetime"),
            ("timezone", "zone"), ("registered owner", "name"), ("computer name", "host"),
            ("primary domain", "domain"), ("last shutdown", "datetime"), ("accounts", "account")]
        assert all(p["kind"] == "value" and p["status"] == "open" for p in parts)

    def test_conjunctions_split_single_words_in_a_list_and_before_a_determiner(self):
        parts = rp.split_request("Network identity — installed NICs, IP and MAC, and which card was in use during the setup.")
        assert [p["text"] for p in parts] == ["installed NICs", "IP", "MAC", "which card was in use during the setup"]
        assert [p["type"] for p in parts][1:3] == ["ip", "mac"]
        parts = rp.split_request("Network — the delivery IP and the C2 IP.")
        assert [(p["text"], p["type"]) for p in parts] == [("the delivery IP", "ip"), ("the C2 IP", "ip")]

    def test_a_relation_request_is_one_relation_part(self):
        parts = rp.split_request("Cross-evidence link — prove the connection between USB content and network traffic.")
        assert len(parts) == 1 and parts[0]["kind"] == "relation" and parts[0]["type"] == "relation"

    def test_guidance_is_dropped_and_a_parenthesised_list_is_opened(self):
        parts = rp.split_request("Baseline — both operating systems; the server's local time (beware: the host clocks "
                                 "drift by several minutes — a sync fault, not tampering).")
        assert [p["text"] for p in parts] == ["both operating systems", "the server's local time"]
        parts = rp.split_request("Intent — locate and characterise the planning material (outline, plan documents, "
                                 "presentation) and the web-search history that shows preparation.")
        assert [p["text"] for p in parts][:4] == ["the planning material", "outline", "plan documents", "presentation"]
        assert parts[-1]["text"].startswith("the web-search history") and parts[-1]["type"] == "list"

    def test_children_are_the_parts_and_an_umbrella_is_one_narrative_part(self):
        parts = rp.split_request("Who used it — main and last user.", ["the account", "the artefact that binds it"])
        assert [p["text"] for p in parts] == ["the account", "the artefact that binds it"]
        parts = rp.split_request("What happened on the hosts?")
        assert len(parts) == 1 and parts[0]["kind"] == "umbrella" and parts[0]["type"] == "narrative"

    def test_a_question_word_types_the_part(self):
        parts = rp.split_request("Lateral movement — access to the desktop, when and with which credentials.")
        assert [(p["text"], p["type"]) for p in parts] == [
            ("access to the desktop", "name"), ("when", "datetime"), ("with which credentials", "account")]
        assert rp.split_request("Malware — whether the machine carries viruses.")[0]["type"] == "yes_no"

    def test_parts_keep_their_status_across_a_re_split(self):
        task = {"text": "Network — the delivery IP and the C2 IP.", "status": "open"}
        assert rp.ensure_parts(task)
        task["parts"][0]["status"] = "answered"; task["parts"][0]["value"] = "203.0.113.10"
        assert not rp.ensure_parts(task)
        task["text"] = "Network — the delivery IP and the C2 IP, and the beacon interval."
        assert rp.ensure_parts(task)
        assert task["parts"][0]["status"] == "answered" and task["parts"][0]["value"] == "203.0.113.10"
        assert task["parts"][2]["status"] == "open"


class TestStatus:
    def _task(self, statuses, bases=None):
        parts = []
        for i, st in enumerate(statuses, 1):
            p = {"id": f"p{i}", "text": f"part {i}", "type": "name", "kind": "value", "status": st,
                 "claim_ids": [], "value": "", "limitation": {}}
            if st == "limited":
                p["limitation"] = {"basis": (bases or {}).get(i, "examined"), "reason": "x" * 20, "call_ids": []}
            parts.append(p)
        return {"text": "q", "status": "open", "related_claim_ids": [], "parts": parts}

    def test_the_rule_is_total(self):
        assert rp.derive_status(self._task(["answered", "answered"])) == "answered"
        assert rp.derive_status(self._task(["answered", "limited"])) == "answered"
        assert rp.derive_status(self._task(["limited", "limited"])) == "blocked_missing_evidence"
        assert rp.derive_status(self._task(["limited", "limited"], {1: "absent", 2: "examined"})) == "blocked_missing_evidence"
        assert rp.derive_status(self._task(["answered", "open"])) == "partial"
        assert rp.derive_status(self._task(["limited", "open"])) == "partial"
        assert rp.derive_status(self._task(["open", "open"])) == "open"
        t = self._task(["open"]); t["related_claim_ids"] = ["C1"]
        assert rp.derive_status(t) == "in_progress"

    def test_markers_and_partless_tasks_keep_their_status(self):
        t = self._task(["answered"]); t["status"] = "reopened"
        assert rp.derive_status(t) == "reopened" and rp.derive_status(t, keep_markers=False) == "answered"
        t["status"] = "dropped"
        assert rp.derive_status(t, keep_markers=False) == "dropped"
        assert rp.derive_status({"text": "q", "status": "partial"}) == "partial"


class TestAssign:
    NET = _node("N1", "Network: delivery IP is 203.0.113.44 (external, attacker host 'attacker-vm'); C2 IP is 10.0.0.90 (internal).", kind="conclusion")

    def _task(self, text):
        t = {"text": text, "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        return t

    def test_two_parts_of_one_kind_take_their_own_values(self):
        t = self._task("Network — the delivery IP and the C2 IP.")
        assert rp.assign(t, {"N1": self.NET}, ["N1"]) == ["p1", "p2"]
        assert [p["value"] for p in t["parts"]] == ["203.0.113.44", "10.0.0.90"]
        assert rp.derive_status(t) == "answered"

    def test_a_value_of_the_right_kind_in_the_wrong_clause_does_not_answer(self):
        t = self._task("Device and system baseline — install date, timezone.")
        acq = _node("C1", "Device and system baseline: the seized evidence is an EnCase image. Acquired 2031-09-20 10:00 UTC by the examiner.")
        assert rp.assign(t, {"C1": acq}, ["C1"]) == []
        inst = _node("C2", "Windows XP was installed on 2031-08-19 21:05:40 UTC (SOFTWARE InstallDate).")
        assert rp.assign(t, {"C1": acq, "C2": inst}, ["C1", "C2"]) == ["p1"]
        assert t["parts"][0]["value"] == "2031-08-19 21:05:40 UTC" and t["parts"][1]["status"] == "open"

    def test_observations_answer_and_gaps_and_absences_do_not(self):
        t = self._task("Baseline — timezone.")
        obs = _node("O1", "The time zone of the notebook is Pacific Standard Time (SYSTEM TimeZoneInformation).", kind="observation")
        gap = _node("C9", "Absence hypothesis: the timezone was never examined, 3 unexamined categories.")
        assert rp.assign(t, {"C9": gap}, ["C9"]) == []
        assert rp.assign(t, {"O1": obs}, ["O1"]) == ["p1"]

    def test_lexical_parts_close_only_on_the_analysts_update(self):
        t = self._task("Malware — whether the machine carries viruses.")
        det = _node("C3", "ClamAV detected Win.Trojan.Example-9 in helper.dll on the notebook.")
        assert rp.assign(t, {"C3": det}, ["C3"]) == []
        assert rp.assign(t, {"C3": det}, ["C3"], lenient=True) == ["p1"]

    def test_a_reading_never_closes_a_lexical_part(self):
        t = self._task("Malware — whether the machine carries viruses.")
        text = "ClamAV detected Win.Trojan.Example-9 in helper.dll on the notebook."
        obs = _node("O3", text, kind="observation")
        det = _node("C3", text)
        assert rp.assign(t, {"O3": obs}, ["O3"], lenient=True) == []
        assert rp.assign(t, {"C3": det}, ["C3"], lenient=True) == ["p1"]

    def test_a_relation_part_needs_a_named_belief_that_states_the_relation(self):
        t = self._task("Cross-evidence link — prove the connection between USB content and network traffic.")
        diary = _node("C1", "The diary carved from the USB key holds the anti-forensics narrative.")
        same = _node("C2", "photo1.jpg carved from the USB key is identical to the photo1.jpg uploaded in the FTP session of the network capture.")
        assert rp.assign(t, {"C1": diary, "C2": same}, ["C1", "C2"], lenient=True) == []
        assert rp.assign(t, {"C1": diary, "C2": same}, ["C1"], explicit={"p1": ["C1"]}) == []
        assert rp.assign(t, {"C1": diary, "C2": same}, ["C2"], explicit={"p1": ["C2"]}) == ["p1"]

    def test_gone_beliefs_reopen_their_parts_and_a_successor_is_re_tested(self):
        t = self._task("Network — the delivery IP and the C2 IP.")
        nodes = {"N1": self.NET}
        rp.assign(t, nodes, ["N1"])
        nodes["N1"] = dict(self.NET, status="superseded")
        nodes["N2"] = _node("N2", "Network: delivery IP is 203.0.113.44; the C2 IP could not be established.", kind="conclusion")
        assert rp.carry(t, "N1", "N2", nodes) == ["p1", "p2"]
        assert t["parts"][0]["status"] == "answered" and t["parts"][1]["status"] == "open"
        nodes["N2"]["status"] = "withdrawn"
        assert rp.clear_gone(t, nodes) == ["p1"]

    def test_the_analysts_close_survives_a_supersession_that_still_answers_the_part(self):
        t = self._task("Network — the delivery IP and the C2 IP.")
        nodes = {"N1": self.NET}
        rp.assign(t, nodes, ["N1"])
        for p in t["parts"]:
            p["closed_by"] = "analyst"   # as update_task stamps a close that names N1
        nodes["N1"] = dict(self.NET, status="superseded")
        nodes["N2"] = _node("N2", "Network: delivery IP is 203.0.113.44; the C2 IP could not be established.", kind="conclusion")
        rp.carry(t, "N1", "N2", nodes)
        assert t["parts"][0]["status"] == "answered" and t["parts"][0]["closed_by"] == "analyst"
        assert t["parts"][1]["status"] == "open" and "closed_by" not in t["parts"][1]

    def test_a_limitation_and_the_summary(self):
        t = self._task("Baseline — timezone, accounts.")
        rp.limit(t["parts"][1], "source_absent", "no SAM hive under config/", [12])
        assert t["parts"][1]["status"] == "limited" and t["parts"][1]["limitation"]["call_ids"] == [12]
        lines = rp.summary_lines(t)
        assert lines[0].endswith("open") and "not determined: source_absent" in lines[1]


class TestLimitationsThroughTheTool:
    """A limitation states why a part cannot be answered, with a basis the
    case can be held to: an absent source the case holds is refused, an
    examination cites the successful read, an unreadable source the failed
    read, an exclusion the brief's own words."""

    def _case(self, tmp_path, brief="**Case ID:** X\n\n## Investigation Requests\n- Baseline — timezone, accounts.\n"):
        from core.investigation_tasks import reconcile_case_md
        case = tmp_path / "X"
        (case / ".atlas").mkdir(parents=True)
        (case / "CASE.md").write_text(brief, encoding="utf-8")
        r = reconcile_case_md(case)
        return case, r["tasks"][0]["id"]

    def _trace(self, monkeypatch, entries):
        from core import execution_log
        class _Idx:
            by_call_id = entries
        monkeypatch.setattr(execution_log.log, "index", lambda: _Idx())

    def test_answered_is_refused_while_a_part_is_open_and_the_reply_names_it(self, tmp_path):
        from core.claim_graph import add_claim
        from core.investigation_tasks import update_task
        case, tid = self._case(tmp_path)
        cid = add_claim(case, "The time zone of the notebook is Pacific Standard Time (SYSTEM TimeZoneInformation).",
                        confidence="LIKELY", enforce_validation=False)["node_id"]
        r = update_task(case, tid, status="answered", related_claim_ids=[cid])
        assert not r["success"] and r["gate"] == "task_parts_open"
        # The open part is counted in the error and listed first under
        # parts with its type as the part lines print it; no clause about
        # the call's belief, which holds p1.
        assert ("and 1 is open (the first line under parts; when parts is cut, "
                "parts_not_shown counts the lines left out") in r["error"]
        assert ". Name in parts the belief that answers each open part" in r["error"]
        assert "needs a value of kind" not in r["error"] and "answer no part" not in r["error"]
        # The refused label keeps what held: the part the link answers and
        # the link are stored, named in the reply once and printed.
        from core.investigation_tasks import load_tasks
        assert f"saved by this call: p1 answered: Pacific Standard Time by {cid}, links {cid}. " in r["error"]
        assert "saved" not in r and "verdicts" not in r
        stored = load_tasks(case)["tasks"][0]
        assert stored["status"] == "partial" and stored["related_claim_ids"] == [cid]
        assert r["parts"] == rp.summary_lines(stored)[::-1] and r["parts"][0] == "p2 accounts (account) open"
        assert "answered: Pacific Standard Time" in r["parts"][1]
        # The close sent after it names the same belief: related, as the
        # stored answer of a part, whatever words the request uses.
        r = update_task(case, tid, status="partial", related_claim_ids=[cid])
        assert r["success"] and r["task"]["status"] == "partial"

    def test_an_absent_source_the_case_holds_is_refused(self, tmp_path, monkeypatch):
        from core.investigation_tasks import update_task
        case, tid = self._case(tmp_path)
        monkeypatch.setattr("core.artifact_value.known_artifacts",
                            lambda cd: {"evidence/tree/windows/system32/config/sam": {
                                "name": "SAM", "path": "evidence/tree/Windows/System32/config/SAM"}})
        r = update_task(case, tid, parts={"p2": {"limitation": {
            "basis": "source_absent", "reason": "no SAM hive was collected for the notebook"}}})
        assert not r["success"] and r["gate"] == "task_part_limitation"
        assert "'evidence/tree/Windows/System32/config/SAM' is present" in r["error"]
        r = update_task(case, tid, parts={"p2": {"limitation": {
            "basis": "source_absent", "reason": "no SECURITY hive was collected for the notebook"}}})
        assert r["success"] and r["task"]["parts"][1]["status"] == "limited"

    def test_examined_needs_a_successful_read_of_the_source(self, tmp_path, monkeypatch):
        from core.investigation_tasks import update_task
        case, tid = self._case(tmp_path)
        self._trace(monkeypatch, {
            12: {"mcp_tool": "misc:list_evidence_dir", "success": True, "cmd": "ls config/SAM"},
            13: {"mcp_tool": "ez:ez_recmd_hive", "success": True, "evidence_ref": "evidence/config/SAM"},
            14: {"mcp_tool": "ez:ez_recmd_hive", "success": False, "evidence_ref": "evidence/config/SAM", "stderr": "corrupt"},
        })
        bad = update_task(case, tid, parts={"p2": {"limitation": {
            "basis": "examined", "reason": "the SAM hive was parsed and lists no user account", "call_ids": [12]}}})
        assert not bad["success"] and "needs a successful read of the source" in bad["error"]
        assert "call 12 names the source without reading its content" in bad["error"]
        good = update_task(case, tid, parts={"p2": {"limitation": {
            "basis": "examined", "reason": "the SAM hive was parsed and lists no user account", "call_ids": [13]}}})
        assert good["success"] and good["task"]["parts"][1]["limitation"]["call_ids"] == [13]
        unread = update_task(case, tid, parts={"p1": {"limitation": {
            "basis": "unreadable", "reason": "the SAM hive could not be parsed, the file is corrupt", "call_ids": [13]}}})
        assert not unread["success"]
        unread = update_task(case, tid, parts={"p1": {"limitation": {
            "basis": "unreadable", "reason": "the SAM hive could not be parsed, the file is corrupt", "call_ids": [14]}}})
        assert unread["success"] and unread["task"]["status"] == "blocked_missing_evidence"

    def test_out_of_scope_needs_the_briefs_exclusion(self, tmp_path):
        from core.investigation_tasks import update_task
        case, tid = self._case(tmp_path)
        r = update_task(case, tid, parts={"p2": {"limitation": {
            "basis": "out_of_scope", "reason": "the accounts are not asked for by the requester"}}})
        assert not r["success"]
        case2, tid2 = self._case(tmp_path / "b", "**Case ID:** Y\n\nAccounts are out of scope for this engagement.\n\n"
                                 "## Investigation Requests\n- Baseline — timezone, accounts.\n")
        r = update_task(case2, tid2, parts={"p2": {"limitation": {
            "basis": "out_of_scope", "reason": "the brief puts the accounts out of scope"}}})
        assert r["success"]

    # A close whose parts are all decided: the parts give the status, so the
    # open-part refusal has nothing to name and is never the reply.
    SCOPED = ("**Case ID:** Y\n\nAccounts are out of scope for this engagement.\n\n"
              "## Investigation Requests\n- Baseline — timezone, accounts.\n")
    ZONE = "The time zone of the notebook is Pacific Standard Time (SYSTEM TimeZoneInformation)."
    # Shares the question's words (the relatedness gate passes) and states
    # no value, so it answers no part.
    NO_VALUE = "The timezone of the notebook and its accounts were not recoverable."
    OUT: ClassVar[dict] = {"limitation": {"basis": "out_of_scope", "reason": "the brief puts the accounts out of scope"}}
    ABSENT: ClassVar[dict] = {"limitation": {"basis": "source_absent", "reason": "no SYSTEM hive was collected for the notebook"}}

    def _belief(self, case, statement):
        from core.claim_graph import add_claim
        return add_claim(case, statement, confidence="LIKELY", enforce_validation=False)["node_id"]

    def _hold(self, monkeypatch):
        monkeypatch.setattr("core.evidence_depth.task_depth", lambda c, task: (False, "CORP-WS01: read 1, open 3"))

    def test_blocked_asked_over_an_answered_part_is_stored_answered_with_a_note(self, tmp_path):
        from core.investigation_tasks import load_tasks, update_task
        case, tid = self._case(tmp_path, self.SCOPED)
        cid = self._belief(case, self.ZONE)
        r = update_task(case, tid, status="blocked_missing_evidence", parts={"p1": {"claim_ids": [cid]}, "p2": self.OUT})
        t = load_tasks(case)["tasks"][0]
        assert r["success"] and r["task"]["status"] == "answered" and t["status"] == "answered"
        assert [p["status"] for p in t["parts"]] == ["answered", "limited"]
        assert t["parts"][1]["limitation"]["basis"] == "out_of_scope"
        note, = r["notes"]
        assert "the parts give 'answered', not 'blocked_missing_evidence'" in note
        assert "(1 answered, 1 limited)" in note
        assert "the limited parts stay in the answer as not determined" in note
        assert "open:" not in str(r)

    def test_answered_asked_over_limited_parts_alone_is_refused_and_names_them(self, tmp_path):
        from core.investigation_tasks import load_tasks, update_task
        case, tid = self._case(tmp_path, self.SCOPED)
        cid = self._belief(case, self.NO_VALUE)
        # The limitations sent with the close: the label is refused, the
        # limitations and the link are kept under the status the parts give.
        r = update_task(case, tid, status="answered", related_claim_ids=[cid], parts={"p1": self.ABSENT, "p2": self.OUT})
        assert not r["success"] and r["gate"] == "task_no_part_answered"
        assert r["error"].startswith("p1 saved; p2 saved; status 'answered' refused, the task is "
                                     "'blocked_missing_evidence'; saved by this call: p1 limited: source_absent, "
                                     f"p2 limited: out_of_scope, links {cid}. 'answered' needs a part answered")
        saved = load_tasks(case)["tasks"][0]
        assert saved["status"] == "blocked_missing_evidence" and saved["related_claim_ids"] == [cid]
        assert [p["status"] for p in saved["parts"]] == ["limited", "limited"]
        # The close alone, over the stored limitations: the same refusal,
        # nothing new, and they stand.
        r = update_task(case, tid, status="answered", related_claim_ids=[cid])
        assert not r["success"] and r["gate"] == "task_no_part_answered" and "saved" not in r
        assert "saved by this call: nothing new" in r["error"]
        assert "every part is limited (2 parts, each listed under parts with its basis)" in r["error"]
        assert [line.split("not determined: ")[1].split(" — ")[0] for line in r["parts"]] == [
            "source_absent", "out_of_scope"]
        assert 'parts={"<id>": {"claim_ids": [...]}}' in r["error"]
        assert "the limitations stand and give the request 'blocked_missing_evidence'" in r["error"]
        assert "open:" not in r["error"] and "Nothing was recorded" not in r["error"]
        assert load_tasks(case)["tasks"][0] == saved

    def test_a_belief_in_other_words_reaches_the_limited_part_it_answers(self, tmp_path):
        from core.investigation_tasks import load_tasks, update_task
        # The belief states the value and shares no word with the request
        # ("time zone" beside "timezone"): it is related through the part it
        # answers, limited or not, so the close reaches the refusal that
        # names the way out, and the way out holds under the asked label.
        case, tid = self._case(tmp_path, self.SCOPED)
        cid = self._belief(case, self.ZONE)
        assert update_task(case, tid, parts={"p1": self.ABSENT, "p2": self.OUT})["success"]
        r = update_task(case, tid, status="answered", related_claim_ids=[cid])
        assert not r["success"] and r["gate"] == "task_no_part_answered"
        assert any(c.startswith(cid) for c in r["candidates"])
        r = update_task(case, tid, status="answered", related_claim_ids=[cid], parts={"p1": {"claim_ids": [cid]}})
        t = load_tasks(case)["tasks"][0]
        assert r["success"] and t["status"] == "answered" and [p["status"] for p in t["parts"]] == ["answered", "limited"]
        # The same way out with no link named beside it, in one call.
        case, tid = self._case(tmp_path / "b", self.SCOPED)
        cid = self._belief(case, self.ZONE)
        assert update_task(case, tid, parts={"p1": self.ABSENT, "p2": self.OUT})["success"]
        r = update_task(case, tid, status="answered", parts={"p1": {"claim_ids": [cid]}})
        assert r["success"] and load_tasks(case)["tasks"][0]["status"] == "answered"
        # A belief that answers no part stays unrelated, limited parts or not.
        case, tid = self._case(tmp_path / "c", self.SCOPED)
        other = self._belief(case, "The desktop wallpaper of the notebook is a mountain photograph.")
        assert update_task(case, tid, parts={"p1": self.ABSENT, "p2": self.OUT})["success"]
        r = update_task(case, tid, status="answered", related_claim_ids=[other])
        assert not r["success"] and r["gate"] == "task_answer_unrelated"

    def test_a_close_reads_support_as_the_close_out_does(self, tmp_path):
        from core.claim_graph import supersede
        from core.investigation_tasks import _support_ids, load_tasks, repair_unsupported_answers, update_task

        def stored(case):
            t = load_tasks(case)["tasks"][0]
            return t["status"], t["related_claim_ids"], [p["status"] for p in t["parts"]]

        # A part answered through parts alone (no related id) supports the
        # close under every label: the right label is never the refused one.
        for name, label in (("a", "answered"), ("b", "blocked_missing_evidence"), ("c", "partial")):
            case, tid = self._case(tmp_path / name, self.SCOPED)
            cid = self._belief(case, self.ZONE)
            assert update_task(case, tid, parts={"p1": {"claim_ids": [cid]}})["success"]
            r = update_task(case, tid, status=label, parts={"p2": self.OUT})
            assert r["success"], (label, r)
            assert stored(case) == ("answered", [], ["answered", "limited"])
        # The state the tool stored is one it accepts again, and the
        # close-out keeps it.
        for label in ("answered", "partial"):
            assert update_task(case, tid, status=label)["success"]
            assert stored(case) == ("answered", [], ["answered", "limited"])
        assert repair_unsupported_answers(case) == []
        # A belief that is gone supports nothing, named for a part or not.
        case, tid = self._case(tmp_path / "d", self.SCOPED)
        gone = self._belief(case, self.ZONE)
        assert supersede(case, gone, reason="the hive read was of another machine")["success"]
        r = update_task(case, tid, status="answered", parts={"p1": {"claim_ids": [gone]}})
        assert not r["success"] and r["gate"] == "task_answer_unsupported"
        assert stored(case) == ("open", [], ["open", "open"])
        # A task without parts reads no parts: naming a belief there is no support.
        assert _support_ids({"related_claim_ids": []}, None, {"p1": {"claim_ids": ["C0001"]}}) == []
        assert _support_ids({"related_claim_ids": ["C0001"]}, ["C0002"], None) == ["C0002"]

    def test_a_held_close_is_refused_whatever_label_asks_for_it(self, tmp_path, monkeypatch):
        from core.investigation_tasks import load_tasks, update_task
        case, tid = self._case(tmp_path, self.SCOPED)
        cid = self._belief(case, self.ZONE)
        self._hold(monkeypatch)
        r = update_task(case, tid, status="blocked_missing_evidence", parts={"p1": {"claim_ids": [cid]}, "p2": self.OUT})
        assert not r["success"] and r["gate"] == "task_depth_hold"
        assert ("The parts give 'answered', not 'blocked_missing_evidence' (no part is open). "
                "'answered' is held: the question is host-wide") in r["error"]
        assert "fact = on a checked fact): CORP-WS01: read 1, open 3." in r["error"]
        assert "Read the cheap and medium content classes of those hosts" in r["error"]
        # No leave is offered, and 'partial' is the close that stands.
        assert "status='partial' is its valid close" in r["error"]
        assert "decided" not in r["error"] and "leave the label" not in r["error"]
        # The parts are stored and the question stays partial: it closes by
        # itself at depth, and the text asks for no second close.
        assert "the question closes by itself, no second close is needed" in r["error"]
        assert "then close;" not in r["error"]
        after = load_tasks(case)["tasks"][0]
        assert after["status"] == "partial" and [p["status"] for p in after["parts"]] == ["answered", "limited"]
        assert r["parts"] == rp.summary_lines(after)
        monkeypatch.setattr("core.evidence_depth.task_depth", lambda c, task: (True, "CORP-WS01: read 4"))
        assert load_tasks(case)["tasks"][0]["status"] == "answered"

    @pytest.mark.parametrize("structural, label", [("1", "(account)"), ("0", "(needs a value of kind account)")])
    def test_the_open_part_refusal_is_reached_only_with_an_open_part_to_name(self, tmp_path, monkeypatch,
                                                                             structural, label):
        from core.investigation_tasks import update_task
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)

        def call(name, statement, **kw):
            case, tid = self._case(tmp_path / name, self.SCOPED)
            cid = self._belief(case, statement)
            if kw.pop("link", True):
                kw["parts"] = {"p1": {"claim_ids": [cid]}, **kw.get("parts", {})}
            else:
                kw["related_claim_ids"] = [cid]
            return update_task(case, tid, **kw)

        granted = call("a", self.ZONE, status="blocked_missing_evidence", parts={"p2": self.OUT})
        unanswered = call("b", self.NO_VALUE, status="answered", link=False, parts={"p1": self.ABSENT, "p2": self.OUT})
        open_part = call("d", self.ZONE, status="blocked_missing_evidence")
        self._hold(monkeypatch)
        held = call("c", self.ZONE, status="blocked_missing_evidence", parts={"p2": self.OUT})
        assert [r.get("gate") for r in (granted, unanswered, held, open_part)] == [
            None, "task_no_part_answered", "task_depth_hold", "task_parts_open"]
        assert all(" under parts; when parts is cut" not in str(r) for r in (granted, unanswered, held))
        # The open part is counted in the error and named once, first under
        # parts, with its kind as the part lines print it.
        assert "and 1 is open (the first line under parts; " in open_part["error"]
        assert label not in open_part["error"] and open_part["parts"][0] == "p2 accounts (account) open"


class TestARefusedCallKeepsWhatHeld:
    """update_task judges each part on its own and a status against the
    parts: a refusal after the parts are read stores what held under the
    status the parts give, and its reply reads the stored state."""

    BRIEF = ("**Case ID:** Y\n\nAccounts are out of scope for this engagement.\n\n"
             "## Investigation Requests\n- Baseline — timezone, accounts.\n")
    ZONE = "The time zone of the notebook is Pacific Standard Time (SYSTEM TimeZoneInformation)."
    BOTH = "The time zone of the notebook is Pacific Standard Time and the account jane.doe is its only local account."
    # Shares the question's words and states no value: it answers no part.
    NO_VALUE = "The timezone of the notebook and its accounts were not recoverable."
    GAP = "The accounts of the notebook could not be determined: the SAM hive was not collected."
    OUT: ClassVar[dict] = {"limitation": {"basis": "out_of_scope", "reason": "the brief puts the accounts out of scope"}}
    ABSENT: ClassVar[dict] = {"limitation": {"basis": "source_absent", "reason": "no SYSTEM hive was collected for the notebook"}}
    BAD: ClassVar[dict] = {"limitation": {"basis": "guessed", "reason": "the accounts were not looked at in this run"}}

    @staticmethod
    def _verdicts(r):
        """The error's verdict lines: one per part sent (up to 8), then the status line."""
        return r["error"].partition("; saved by this call: ")[0].split("; ")

    @staticmethod
    def _saved(r):
        """The error's "saved by this call" clause."""
        return r["error"].partition("saved by this call: ")[2].partition(". ")[0]

    def _case(self, root, *statements):
        from core.claim_graph import add_claim
        from core.investigation_tasks import reconcile_case_md
        case = root / "Y"
        (case / ".atlas").mkdir(parents=True)
        (case / "CASE.md").write_text(self.BRIEF, encoding="utf-8")
        tid = reconcile_case_md(case)["tasks"][0]["id"]
        return case, tid, [add_claim(case, s, confidence="LIKELY", enforce_validation=False)["node_id"]
                           for s in statements]

    @staticmethod
    def _stored(case):
        from core.investigation_tasks import load_tasks
        t = load_tasks(case)["tasks"][0]
        return {k: t[k] for k in ("status", "related_claim_ids", "parts")}

    @pytest.mark.parametrize("structural", ["1", "0"])
    def test_a_status_refused_after_the_parts_stores_what_the_same_call_stores_as_partial(
            self, tmp_path, monkeypatch, structural):
        """The rule of every refusal after the loop (an open part, no part
        answered, the depth hold under either label): the store ends as the
        same call with status="partial" leaves it. With the structural gate
        off the close itself runs the assign over the stored links."""
        from core.investigation_tasks import load_tasks, save_tasks, update_task
        monkeypatch.setenv("ATLAS_PART_GATE_STRUCTURAL", structural)
        held = {"on": False}
        monkeypatch.setattr("core.evidence_depth.task_depth",
                            lambda c, task: (not held["on"], "CORP-WS01: read 1, open 3"))

        def run(name, status, build, hold=False, stored_links=False):
            case, tid, ids = self._case(tmp_path / name / status, self.ZONE, self.NO_VALUE)
            if stored_links:
                store = load_tasks(case)
                store["tasks"][0]["related_claim_ids"] = [ids[0]]
                save_tasks(case, store)
            held["on"] = hold
            r = update_task(case, tid, status=status, **build(*ids))
            kept = self._stored(case)       # read under the hold: a load derives the status live
            held["on"] = False
            return r, kept

        rows = [
            ("open", "answered", "task_parts_open", "partial", {},
             lambda z, n: {"related_claim_ids": [z], "parts": {"p1": {"claim_ids": [z]}}}),
            ("none", "answered", "task_no_part_answered", "blocked_missing_evidence", {},
             lambda z, n: {"related_claim_ids": [n], "parts": {"p1": self.ABSENT, "p2": self.OUT}}),
            ("held", "answered", "task_depth_hold", "partial", {"hold": True},
             lambda z, n: {"related_claim_ids": [z], "parts": {"p1": {"claim_ids": [z]}, "p2": self.OUT}}),
            ("held-blocked", "blocked_missing_evidence", "task_depth_hold", "partial", {"hold": True},
             lambda z, n: {"related_claim_ids": [z], "parts": {"p1": {"claim_ids": [z]}, "p2": self.OUT}}),
            ("links", "answered", "task_parts_open", "in_progress" if structural == "1" else "partial",
             {"stored_links": True}, lambda z, n: {}),
        ]
        for name, status, gate, expect, how, build in rows:
            refused, kept = run(name, status, build, **how)
            assert not refused["success"] and refused["gate"] == gate, (name, status, refused)
            granted, same = run(name + "-as-partial", "partial", build, **how)
            assert granted["success"], (name, granted)
            assert kept == same and kept["status"] == expect, (name, status)
        # The close over stored links, gate off: the assign it ran is kept.
        if structural == "0":
            assert kept["parts"][0]["status"] == "answered" and self._saved(refused).startswith("p1 answered")

    def test_a_refusal_that_changes_nothing_writes_nothing_and_keeps_the_marker(self, tmp_path):
        from core import investigation_tasks as it
        load_tasks, save_tasks, tasks_path, update_task = it.load_tasks, it.save_tasks, it.tasks_path, it.update_task
        case, tid, (zone,) = self._case(tmp_path, self.ZONE)
        call = {"related_claim_ids": [zone], "parts": {"p1": {"claim_ids": [zone]}}}
        assert update_task(case, tid, **call)["success"]
        store = load_tasks(case)
        store["tasks"][0]["status"] = "reopened"
        save_tasks(case, store)
        before = tasks_path(case).read_bytes()
        r = update_task(case, tid, status="answered", **call)
        assert not r["success"] and r["gate"] == "task_parts_open" and self._saved(r) == "nothing new"
        assert self._verdicts(r) == ["p1 stands as stored", "status 'answered' refused, the task stays 'reopened'"]
        assert "saved by this call: nothing new. " in r["error"] and not {"verdicts", "saved"} & set(r)
        assert tasks_path(case).read_bytes() == before
        assert load_tasks(case)["tasks"][0]["status"] == "reopened"
        # An accepted update writes as it always did: the marker ends there.
        assert update_task(case, tid, status="partial", **call)["success"]
        assert load_tasks(case)["tasks"][0]["status"] == "partial"

    def test_the_longest_refusal_keeps_success_and_gate_in_its_head(self, tmp_path):
        """Two refused parts and a refused status in one reply: the keys
        come success, gate, error, so a reader of the head finds the gate;
        the error opens with the verdict line, the open count follows, then
        the count of reasons (each under refused), and the shape of parts is
        shown once."""
        import json

        from core.investigation_tasks import PARTS_HOW, update_task
        case, tid, (gap,) = self._case(tmp_path, self.GAP)
        r = update_task(case, tid, status="answered", related_claim_ids=[gap],
                        parts={"p1": {"claim_ids": [gap]}, "p2": self.BAD})
        assert list(r)[:3] == ["success", "gate", "error"] and r["gate"] == "task_part_unsupported"
        for text in (json.dumps(r), json.dumps(r, indent=2)):
            assert '"success": false' in text[:300] and '"gate"' in text[:600]
        verdicts = ["p1 refused (stays open)", "p2 refused (stays open)",
                    "status 'answered' refused, the task is 'in_progress'"]
        assert self._verdicts(r) == verdicts and "verdicts" not in r
        head, _, rest = r["error"].partition(". ")
        assert head == "; ".join(verdicts) + f"; saved by this call: links {gap}"
        assert rest.startswith("'answered' needs every part answered or limited, and 2 are open (the first 2 "
                               "lines under parts; ")
        # The belief was sent for p1 and refused there: its own text says
        # why, under refused beside p2's, and the clause about beliefs linked
        # to no part is left out.
        assert (rest.index("2 are open") < rest.index("2 parts were refused as sent and stay as they were, for 2 "
                                                      "different reasons: each reason stands under refused")
                < rest.index("Name in parts the belief that answers each open part"))
        groups = {tuple(g["part_ids"]): g["reason"] for g in r["refused"]}
        assert groups[("p1",)].startswith(f"part p1 ('timezone') is not answered by ['{gap}']")
        assert groups[("p2",)].startswith("p2: limitation basis must be one of")
        assert r["parts"] == ["p1 timezone (zone) open", "p2 accounts (account) open"]
        assert "answer no part" not in r["error"]
        assert r["error"].count(PARTS_HOW) == 1 and r["error"].endswith(PARTS_HOW)
        assert self._stored(case)["status"] == "in_progress"

    @pytest.mark.parametrize("order", [("p1", "p2"), ("p2", "p1")])
    def test_a_part_refused_as_sent_and_answered_through_another_link_is_named_so(self, tmp_path, order):
        """p1's belief also states p2's value, and p2's own spec is refused.
        A belief named for p1 answers p1 only, so p2 stays open. When the
        call also names the belief as a link of the task, the links answer
        what they carry after the parts: in either order p2 ends answered,
        and the verdict, the saved list and the printed parts say the same."""
        from core.investigation_tasks import load_tasks, update_task
        case, tid, (both,) = self._case(tmp_path / "parts", self.BOTH)
        spec = {"p1": {"claim_ids": [both]}, "p2": self.BAD}
        r = update_task(case, tid, parts={k: spec[k] for k in order})
        assert not r["success"] and r["gate"] == "task_part_limitation"
        assert dict(zip(order, self._verdicts(r), strict=False)) == {"p1": "p1 saved", "p2": "p2 refused (stays open)"}
        assert self._saved(r) == f"p1 answered: Pacific Standard Time by {both}"
        stored = load_tasks(case)["tasks"][0]
        assert [p["status"] for p in stored["parts"]] == ["answered", "open"] and stored["status"] == "partial"

        case, tid, (both,) = self._case(tmp_path / "links", self.BOTH)
        r = update_task(case, tid, related_claim_ids=[both], parts={k: spec[k] for k in order})
        assert not r["success"] and r["gate"] == "task_part_limitation"
        verdict = dict(zip(order, self._verdicts(r), strict=False))
        assert verdict["p1"] == "p1 saved"
        assert verdict["p2"] == f"p2 refused as sent, and is answered: jane.doe by {both} through another link of this call"
        assert self._saved(r) == ", ".join([f"p1 answered: Pacific Standard Time by {both}",
                                            f"p2 answered: jane.doe by {both}", f"links {both}"])
        stored = load_tasks(case)["tasks"][0]
        assert r["parts"] == rp.summary_lines(stored)
        assert [p["status"] for p in stored["parts"]] == ["answered", "answered"] and stored["status"] == "answered"
        assert self._verdicts(r)[-1] == "the task is 'answered'"

    def test_an_empty_spec_is_named_as_such_and_a_refused_parts_note_leaves_with_it(self, tmp_path):
        from core.investigation_tasks import tasks_path, update_task
        case, tid, (zone, gap) = self._case(tmp_path, self.ZONE, self.GAP)
        before = tasks_path(case).read_bytes()
        # A belief id where the basis belongs is read as the part's link and
        # noted; the link is refused (a gap states nothing), so is the note.
        r = update_task(case, tid, parts={"p1": {}, "p2": {"limitation": {"basis": gap, "reason": "see the belief"}}})
        assert not r["success"] and r["gate"] == "task_part_unsupported"
        assert self._verdicts(r) == ["p1 carries neither claim_ids nor a limitation (stays open)",
                                     "p2 refused (stays open)"]
        assert self._saved(r) == "nothing new" and "notes" not in r and tasks_path(case).read_bytes() == before
        # The same reading on a part that holds: its note stays with it.
        r = update_task(case, tid, parts={"p1": {"limitation": {"basis": zone, "reason": "see the belief"}}, "p2": self.BAD})
        assert self._verdicts(r)[:2] == ["p1 saved", "p2 refused (stays open)"]
        assert r["notes"] == [f"p1: the limitation's basis named {zone}, read as the part's link"]

    def test_a_refused_relink_keeps_the_stored_answer_and_prints_it(self, tmp_path):
        from core.investigation_tasks import tasks_path, update_task
        case, tid, (zone, gap) = self._case(tmp_path, self.ZONE, self.GAP)
        assert update_task(case, tid, parts={"p1": {"claim_ids": [zone]}})["success"]
        before = tasks_path(case).read_bytes()
        r = update_task(case, tid, parts={"p1": {"claim_ids": [gap]}})
        assert not r["success"] and r["gate"] == "task_part_unsupported"
        assert self._verdicts(r) == ["p1 refused (stays answered)"] and self._saved(r) == "nothing new"
        assert r["parts"] == ["p2 accounts (account) open", f"p1 timezone (zone) answered: Pacific Standard Time [{zone}]"]
        assert tasks_path(case).read_bytes() == before


class TestReportPartLines:
    def test_the_answers_section_lists_each_part(self, tmp_path, monkeypatch):
        # The deterministic part lines (no composed answer; a composed one
        # prints its own part lines, tests/core/test_answer_compose.py).
        monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "0")
        from core.claim_graph import add_claim
        from core.investigation_tasks import reconcile_case_md, update_task
        from core.report_assemble import assemble_client_report
        case = tmp_path / "X"
        (case / ".atlas").mkdir(parents=True)
        (case / "CASE.md").write_text("**Case ID:** X\n\n## Investigation Requests\n"
                                      "- Network — the delivery IP and the C2 IP.\n", encoding="utf-8")
        tid = reconcile_case_md(case)["tasks"][0]["id"]
        cid = add_claim(case, "Network: delivery IP is 203.0.113.44 (external); the C2 IP could not be established.",
                        confidence="LIKELY", host="DC01", enforce_validation=False)["node_id"]
        update_task(case, tid, status="partial", related_claim_ids=[cid])
        update_task(case, tid, parts={"p2": {"limitation": {"basis": "source_absent",
                    "reason": "no proxy or firewall log covers the beacon window"}}})
        text = assemble_client_report(case)
        assert "Parts of the request" in text
        assert "- the delivery IP: answered 203.0.113.44" in text
        assert "- the C2 IP: not determined — source_absent: no proxy or firewall log covers the beacon window" in text


class TestStandardParts:
    def test_an_umbrella_gets_the_tables_parts_per_computer(self):
        parts = rp.standard_parts("What happened on the hosts?", ["DC01", "WS07"])
        assert [p["text"] for p in parts][:4] == ["affected on DC01", "affected on WS07",
                                                  "initial activity on DC01", "initial activity on WS07"]
        assert all(p["kind"] == "standard" for p in parts) and parts[0]["gate"] and parts[0]["host"] == "DC01"
        assert rp.standard_parts("What happened on the hosts?", []) [0]["text"] == "affected"
        assert [p["text"] for p in rp.standard_parts("Did data get stolen, and if yes which one?", ["DC01"])][:2] == [
            "data taken", "the files or data sets taken"]
        assert rp.standard_parts("Which accounts were created?", ["DC01"]) == []

    def test_a_host_answered_not_affected_closes_its_other_parts(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task)
        assert rp.ensure_standard_parts(task, ["DC01", "WS07"])
        assert not rp.ensure_standard_parts(task, ["DC01", "WS07"])
        clean = _node("C1", "No sign of compromise was found on WS07: no foreign logon, no persistence, no beacon.", host="WS07")
        clean["evidence"] = [{"call_id": 41}]
        gate = next(p for p in task["parts"] if p["text"] == "affected on WS07")
        rp.assign(task, {"C1": clean}, ["C1"], explicit={gate["id"]: ["C1"]})
        assert gate["status"] == "answered"
        closed = rp.close_unaffected_hosts(task, {"C1": clean})
        assert len(closed) == 5
        ws07 = [p for p in task["parts"] if p.get("host") == "WS07" and p["kind"] == "standard"]
        assert all(p["status"] in ("answered", "limited") for p in ws07)
        assert all(p["status"] == "open" for p in task["parts"] if p.get("host") == "DC01")
        limited = next(p for p in ws07 if p["status"] == "limited")
        assert limited["limitation"]["basis"] == "examined" and limited["limitation"]["call_ids"] == [41]

    def test_a_per_host_part_takes_that_hosts_belief_only(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, ["DC01", "WS07"])
        first = _node("C2", "Initial attacker activity on DC01 began at 2031-03-01 04:12 UTC with an RDP logon.", host="DC01")
        done = rp.assign(task, {"C2": first}, ["C2"])
        texts = {p["id"]: p for p in task["parts"]}
        assert [texts[i]["text"] for i in done] == ["initial activity on DC01"]

    @staticmethod
    def _std(task):
        return [p for p in task["parts"] if p["kind"] == "standard"]

    def test_open_placeholders_give_way_to_the_hosts_parts_and_a_limited_one_stays(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task)
        assert rp.ensure_standard_parts(task, [])
        placeholders = self._std(task)
        assert [p["id"] for p in placeholders] == [f"s{i}" for i in range(1, 7)] and not any(p["host"] for p in placeholders)
        rp.limit(placeholders[3], "examined", "no persistence mechanism was found on any host", [7])
        for p in task["parts"]:
            p["status"] = p["status"] if p["kind"] == "standard" and p["status"] != "open" else p["status"]
        assert rp.ensure_standard_parts(task, ["CORP-WS01", "CORP-DC01"])
        std = self._std(task)
        assert [p["text"] for p in std if not p["host"]] == ["persistence"]
        assert next(p for p in std if not p["host"])["status"] == "limited"
        assert sorted({p["host"] for p in std if p["host"]}) == ["CORP-DC01", "CORP-WS01"]
        assert [p["id"] for p in std if p["host"]] == [f"s{i}" for i in range(7, 19)]
        assert task["standard_seq"] == 18
        assert not rp.ensure_standard_parts(task, ["CORP-WS01", "CORP-DC01"])

    def test_a_settled_umbrella_reopens_when_hosts_arrive(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, [])
        for p in self._std(task):
            p["status"] = "answered"; p["claim_ids"] = ["C1"]
        assert rp.settle_umbrella(task)
        umbrella = next(p for p in task["parts"] if p["kind"] == "umbrella")
        assert umbrella["status"] == "answered"
        assert rp.ensure_standard_parts(task, ["CORP-WS01"])
        assert umbrella["status"] == "open"
        assert len(self._std(task)) == 12 and all(p["status"] == "answered" for p in self._std(task) if not p["host"])

    def test_an_empty_host_read_keeps_the_per_host_parts(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, ["CORP-WS01"])
        before = [dict(p) for p in task["parts"]]
        assert not rp.ensure_standard_parts(task, [])
        assert task["parts"] == before

    def test_a_host_that_leaves_takes_its_open_parts_and_a_returning_one_gets_fresh_ids(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, ["CORP-WS01", "CORP-DC01"])
        gate = next(p for p in self._std(task) if p["text"] == "affected on CORP-DC01")
        gate["status"] = "answered"; gate["claim_ids"] = ["C1"]
        assert rp.ensure_standard_parts(task, ["CORP-WS01"])
        dc01 = [p for p in self._std(task) if p["host"] == "CORP-DC01"]
        assert [p["text"] for p in dc01] == ["affected on CORP-DC01"] and dc01[0]["status"] == "answered"
        assert rp.ensure_standard_parts(task, ["CORP-WS01", "CORP-DC01"])
        ids = [p["id"] for p in task["parts"]]
        assert len(ids) == len(set(ids))
        texts_by_id = {p["id"]: p["text"] for p in self._std(task)}
        assert "s12" not in texts_by_id or texts_by_id["s12"] != "initial activity on CORP-DC01"
        assert len([p for p in self._std(task) if p["host"] == "CORP-DC01"]) == 6

    def test_an_estate_level_request_is_unchanged_by_hosts(self):
        task = {"text": "How did the attacker gain access?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task)
        rp.ensure_standard_parts(task, [])
        before = [dict(p) for p in task["parts"]]
        assert not rp.ensure_standard_parts(task, ["CORP-WS01", "CORP-DC01"])
        assert task["parts"] == before

    def test_rescope_off_keeps_a_tasks_parts_as_stored_and_gives_a_bare_task_its_parts(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, [])
        before = [dict(p) for p in task["parts"]]
        assert not rp.ensure_standard_parts(task, ["CORP-WS01"], rescope=False)
        assert task["parts"] == before
        bare = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(bare)
        assert rp.ensure_standard_parts(bare, ["CORP-WS01"], rescope=False)
        assert {p["host"] for p in self._std(bare)} == {"CORP-WS01"}


class TestValueTable:
    def test_the_mft_rule_is_anchored_and_syscache_is_demoted(self):
        from core.artifact_value import artifact_score
        assert artifact_score("$MFT", 100_000)[0] == 85
        assert artifact_score("C/$MFTMirr", 4096)[0] < 85
        assert artifact_score("mft.csv", 4096)[0] == 85
        assert artifact_score("Windows/AppCompat/Programs/Amcache.hve", 4096)[0] >= 80
        assert artifact_score("Windows/AppCompat/Programs/Syscache.hve", 4096)[0] == 60
        assert artifact_score("Windows/System32/config/SYSTEM", 4096)[0] == 82


class TestReviewedFixes:
    """Ids and technical tokens are not hosts, a name after "named" is the
    account, a bare file needs a known extension, naming a belief waives the
    part's qualifier, a short request with a table intent takes the table's
    parts, a gate cites the finding's calls, and the umbrella part follows
    its sub-questions."""

    def test_ids_and_technical_tokens_are_not_hosts_and_known_hosts_win(self):
        text = "Device and system baseline (task-0001): the E01 image, computer name N-3B8RTW2PL6XQ9, SP2, MD5 verified; claim C0009; DC01"
        assert [v for v, _ in av.values(text, "host")] == ["N-3B8RTW2PL6XQ9", "DC01"]
        assert [v for v, _ in av.values(text, "host", known_hosts=["DC01"])][0] == "DC01"
        assert av.bind("computer name", "host", "The computer name is N-3B8RTW2PL6XQ9 (task-0001).")[0] == "N-3B8RTW2PL6XQ9"

    def test_named_accounts_and_bare_files(self):
        assert [v for v, _ in av.values("The user named jdoe1 owns the laptop; user creation followed", "account")] == ["jdoe1"]
        assert [v for v, _ in av.values("signed URLs at signin.example and the file keys.csv", "path")] == ["keys.csv"]

    def test_naming_a_belief_waives_the_qualifier(self):
        st = "Initial access to DC01 via RDP brute force from external IP 203.0.113.44 at 2031-03-01 04:14 UTC."
        assert av.bind("the source address", "ip", st) == (None, "")
        assert av.bind("the source address", "ip", st, explicit=True)[0] == "203.0.113.44"
        assert av.bind("when access was gained", "datetime", st, explicit=True)[0] == "2031-03-01 04:14 UTC"
        t = {"text": "How did the attacker gain access to the network?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t); rp.ensure_standard_parts(t, [])
        node = _node("C1", st, host="DC01")
        src = next(p for p in t["parts"] if p["text"] == "the source address")
        assert rp.assign(t, {"C1": node}, ["C1"]) == []
        assert src["id"] in rp.assign(t, {"C1": node}, ["C1"], explicit={src["id"]: ["C1"]})
        assert src["value"] == "203.0.113.44"

    def test_a_short_request_with_a_table_intent_takes_the_tables_parts(self):
        for text, first in (("Did Data get stolen, and if yes which one?", "data taken"),
                            ("How did the Attacker gain Access to the Network?", "the access vector"),
                            ("What type of Attack was it?", "the incident type")):
            t = {"text": text, "status": "open", "related_claim_ids": []}
            rp.ensure_parts(t)
            assert rp.ensure_standard_parts(t, ["HOST-A"])
            assert t["parts"][0]["text"] == first and all(p["kind"] == "standard" for p in t["parts"])
            assert not rp.ensure_standard_parts(t, ["HOST-A"])
        long = {"text": "Network identity — installed NICs, IP and MAC, and which card was in use.", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(long)
        assert not rp.ensure_standard_parts(long, ["HOST-A"])

    def test_the_gate_cites_the_findings_calls_and_the_umbrella_follows_its_parts(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, ["WS07"])
        clean = _node("C1", "No sign of compromise was found on WS07: no foreign logon, no persistence, no beacon.", host="WS07")
        clean["evidence"] = [{"artifact": "evidence/ws07.E01", "locator": "offset 2048", "call_id": 41, "size": 4096}]
        clean["source_finding_call_id"] = 57
        gate = next(p for p in task["parts"] if p["text"] == "affected on WS07")
        rp.assign(task, {"C1": clean}, ["C1"], explicit={gate["id"]: ["C1"]})
        rp.close_unaffected_hosts(task, {"C1": clean})
        limited = next(p for p in task["parts"] if p["status"] == "limited")
        assert limited["limitation"]["call_ids"] == [41, 57]
        assert rp.settle_umbrella(task)
        umbrella = next(p for p in task["parts"] if p["kind"] == "umbrella")
        assert umbrella["status"] == "answered" and umbrella["claim_ids"] == ["C1"]
        assert rp.derive_status(task) == "answered"

    def test_the_pre_report_text_names_the_accepted_bases(self):
        """One JSON example, the shape the tool takes, and every basis by
        name; no pseudo-code a model would echo as a string."""
        import inspect
        import json as _json
        import tools.reasoning as reasoning
        from core.investigation_tasks import PARTS_EXAMPLE, PARTS_HOW
        example = _json.loads(PARTS_EXAMPLE)
        assert all(isinstance(v, dict) for v in example.values())
        assert all(b in PARTS_HOW for b in rp.LIMITATION_BASES) and PARTS_EXAMPLE in PARTS_HOW
        src = inspect.getsource(reasoning._task_disposition_for_report)
        assert "PARTS_HOW" in src and "parts={" not in src


class TestUmbrellaFollowsItsParts:
    def test_the_umbrella_never_closes_ahead_of_its_sub_questions(self):
        task = {"text": "What happened on the hosts?", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(task); rp.ensure_standard_parts(task, ["WS07"])
        node = _node("C1", "Ransomware was found on WS07 after an RDP logon at 2025-01-02 10:00 UTC.", host="WS07")
        rp.assign(task, {"C1": node}, ["C1"], lenient=True)
        umbrella = next(p for p in task["parts"] if p["kind"] == "umbrella")
        assert umbrella["status"] == "open"
        for p in task["parts"]:
            if p["kind"] == "standard":
                p["status"] = "answered"; p["claim_ids"] = ["C1"]
        assert rp.settle_umbrella(task) and umbrella["status"] == "answered"
        task["parts"][1]["status"] = "open"; task["parts"][1]["claim_ids"] = []
        assert rp.settle_umbrella(task) and umbrella["status"] == "open"


class TestStrictKindsAndTheAnalystsLink:
    """A link alone answers a part only for kinds whose value prose can state
    in ways no pattern reads; an ip, mac, email, hash or domain part needs a
    belief that states the value."""

    def _part_task(self, part_text, typ):
        return {"text": "Web activity", "status": "open", "related_claim_ids": [],
                "parts": [{"id": "p1", "text": part_text, "type": typ, "kind": "value", "status": "open",
                           "claim_ids": [], "value": "", "limitation": {}}]}

    def test_a_domain_part_is_not_answered_by_a_linked_belief_without_a_site(self):
        t = self._part_task("which sites the contractor was visiting", "domain")
        node = _node("C1", "The contractor was visiting sites and captured credentials of the operator.")
        assert rp.assign(t, {"C1": node}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == []

    def test_the_same_part_is_answered_by_a_belief_naming_a_site(self):
        t = self._part_task("which sites the contractor was visiting", "domain")
        node = _node("C1", "The contractor was visiting evil.xyz and captured credentials of the operator.")
        assert rp.assign(t, {"C1": node}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == ["p1"]
        assert t["parts"][0]["value"] == "evil.xyz"

    def test_an_account_part_keeps_the_link(self):
        t = self._part_task("the chat account the operator used", "account")
        node = _node("C1", "The operator used the chat account with nick=shadowfox on the relay network.")
        assert rp.assign(t, {"C1": node}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == ["p1"]


class TestTypedIndicatorBinding:
    """A belief that types one of two values of the part's kind answers with
    that value, whatever the word distance: the analyst's typing says which
    value the belief is about. Untyped, or with both typed, the wording
    ("from A to B") ties the part to neither, and the binder names both."""

    ST = "Beacon-over-HTTP C2 channel from HOST-A (10.0.0.5) to 203.0.113.9:80, repeated every 60 s."

    def test_without_typing_neither_value_is_bound_and_both_are_named(self):
        assert av.bind("the C2 IP", "ip", self.ST, explicit=True)[0] is None
        assert av.explicit_candidates("the C2 IP", "ip", self.ST) == ["10.0.0.5", "203.0.113.9"]

    def test_a_typed_indicator_is_preferred_on_every_path(self):
        assert av.bind("the C2 IP", "ip", self.ST, explicit=True, prefer=["203.0.113.9"])[0] == "203.0.113.9"
        assert av.bind("the C2 IP", "ip", self.ST, prefer=["203.0.113.9"])[0] == "203.0.113.9"
        assert av.bind("the IP", "ip", self.ST, prefer=["203.0.113.9"])[0] == "203.0.113.9"

    def test_typing_both_values_says_no_more_than_typing_none(self):
        both = ["10.0.0.5", "203.0.113.9"]
        assert av.bind("the C2 IP", "ip", self.ST, explicit=True, prefer=both)[0] is None
        assert av.explicit_candidates("the C2 IP", "ip", self.ST, prefer=both) == both

    def test_the_part_takes_the_value_its_linked_belief_types(self):
        t = {"text": "Network — the delivery IP and the C2 IP.", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        node = dict(_node("C1", self.ST, host="HOST-A"),
                    indicators=[{"type": "ip", "value": "203.0.113.9", "side": "attacker"}])
        c2 = next(p for p in t["parts"] if "C2" in p["text"])
        assert c2["id"] in rp.assign(t, {"C1": node}, ["C1"], explicit={c2["id"]: ["C1"]})
        assert c2["value"] == "203.0.113.9"


class TestDefaultTypedPartsJudgedOnTheirOwnWords:
    """A part whose words name no kind, in a request with several parts, is
    answered only by a belief that speaks to the part itself."""

    REQUEST = ("Network traces — file transfers in all three pcaps (FTP, HTTP, an encrypted zip and "
               "its password, an executable).")
    HTTP = ("Suspect 10.0.0.34 downloaded alpha4.jpg and alpha5.gif via HTTP from www.example.edu "
            "(10.0.0.37) in capture2.pcap.")
    FTP = "An FTP session in capture.pcap uploaded bundle.zip to 10.0.0.40:21 as USER jdoe."

    def _task(self):
        t = {"text": self.REQUEST, "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        return t

    def test_a_belief_about_the_request_answers_only_the_parts_it_speaks_to(self):
        t = self._task()
        nodes = {"C1": _node("C1", self.HTTP)}
        rp.assign(t, nodes, ["C1"], lenient=True)
        status = {p["text"]: p["status"] for p in t["parts"]}
        assert status["HTTP"] == "answered"
        assert status["FTP"] == "open"
        assert status["an encrypted zip and its password"] == "open"

    def test_the_belief_that_speaks_to_the_part_answers_it(self):
        t = self._task()
        nodes = {"C1": _node("C1", self.HTTP), "C2": _node("C2", self.FTP)}
        rp.assign(t, nodes, ["C1", "C2"], lenient=True)
        ftp = next(p for p in t["parts"] if p["text"] == "FTP")
        assert ftp["status"] == "answered" and ftp["claim_ids"] == ["C2"]


class TestANamedBeliefAnswersADefaultPartInAnyClause:
    """A belief the analyst named for a part whose words name no kind answers
    it through any clause that carries the part's words; a belief only linked
    to the task needs them in its lead. A statement that reports a gap
    answers nothing."""

    REQUEST = "Anti-forensics — applied separately on KEY-0, on KEY-1, and on KEY-2."
    COMBINED = ("Anti-forensics on KEY-1: every file on the FAT32 volume was deleted, leaving "
                "orphaned entries. Anti-forensics on KEY-2: the disc was burned as a UDF session.")

    def _task(self):
        t = {"text": self.REQUEST, "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        return t, {p["text"]: p for p in t["parts"]}

    def test_a_named_belief_answers_each_part_it_walks_through(self):
        t, by = self._task()
        ids = [by["on KEY-1"]["id"], by["on KEY-2"]["id"]]
        rp.assign(t, {"C1": _node("C1", self.COMBINED)}, ["C1"],
                  explicit={i: ["C1"] for i in ids}, lenient=True)
        assert by["on KEY-1"]["status"] == "answered"
        assert by["on KEY-2"]["status"] == "answered" and by["on KEY-2"]["bound_by"] == "analyst"

    def test_a_linked_belief_answers_only_the_part_its_lead_carries(self):
        t, by = self._task()
        rp.assign(t, {"C1": _node("C1", self.COMBINED)}, ["C1"], lenient=True)
        assert by["on KEY-1"]["status"] == "answered"
        assert by["on KEY-2"]["status"] == "open"

    def test_a_later_gap_answers_nothing(self):
        t, by = self._task()
        node = _node("C1", "Anti-forensics on KEY-1: every file was deleted. KEY-2 was not examined "
                           "(its image is unreadable).")
        rp.assign(t, {"C1": node}, ["C1"], explicit={by["on KEY-2"]["id"]: ["C1"]}, lenient=True)
        assert by["on KEY-2"]["status"] == "open"

    def test_a_later_statement_that_nothing_was_found_answers_its_part(self):
        t, by = self._task()
        node = _node("C1", "Anti-forensics on KEY-1: every file was deleted. On KEY-2 no wiping "
                           "tool artifacts were found.")
        rp.assign(t, {"C1": node}, ["C1"], explicit={by["on KEY-2"]["id"]: ["C1"]}, lenient=True)
        assert by["on KEY-2"]["status"] == "answered" and by["on KEY-2"]["bound_by"] == "analyst"

    def test_a_named_belief_about_another_part_stays_refused(self):
        t = {"text": TestDefaultTypedPartsJudgedOnTheirOwnWords.REQUEST, "status": "open",
             "related_claim_ids": []}
        rp.ensure_parts(t)
        ftp = next(p for p in t["parts"] if p["text"] == "FTP")
        node = _node("C1", TestDefaultTypedPartsJudgedOnTheirOwnWords.HTTP)
        rp.assign(t, {"C1": node}, ["C1"], explicit={ftp["id"]: ["C1"]}, lenient=True)
        assert ftp["status"] == "open"

    def test_a_successor_keeps_the_part_through_a_later_clause(self):
        t, by = self._task()
        key2 = by["on KEY-2"]
        nodes = {"C1": _node("C1", self.COMBINED)}
        rp.assign(t, nodes, ["C1"], explicit={key2["id"]: ["C1"]}, lenient=True)
        nodes["C2"] = _node("C2", self.COMBINED.replace("UDF session", "UDF session at 10:02 UTC"))
        nodes["C1"]["status"] = "superseded"
        rp.carry(t, "C1", "C2", nodes)
        assert key2["status"] == "answered" and key2["claim_ids"] == ["C2"]


def test_a_value_part_is_not_answered_by_a_later_absence_in_its_named_belief():
    t = {"text": "Accounts", "status": "open", "related_claim_ids": [],
         "parts": [{"id": "p1", "text": "the chat account on KEY-2", "type": "account", "kind": "value",
                    "status": "open", "claim_ids": [], "value": "", "limitation": {}}]}
    node = _node("C1", "Mail on KEY-1 was read in a webmail session. On KEY-2 no chat account was found.")
    assert rp.assign(t, {"C1": node}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == []


def test_a_single_part_is_not_answered_through_its_requests_label():
    t = {"text": "Ransomware — the demand amount.", "status": "open", "related_claim_ids": []}
    rp.ensure_parts(t)
    node = _node("C1", "Ransomware persistence runs via a scheduled task named UpdateCheck at every login.")
    pid = t["parts"][0]["id"]
    rp.assign(t, {"C1": node}, ["C1"], explicit={pid: ["C1"]}, lenient=True)
    assert t["parts"][0]["status"] == "open"


class TestNumberedNames:
    """"USB#2" and "USB#3" share every word the part tests compare: a belief
    answers the part's numbered name only when it writes that number."""

    USB3 = _node("C1", "Files were copied to USB#3 at 2031-03-04 10:00 UTC.")

    @pytest.mark.parametrize("text, carried", [
        ("copied to usb #2", True), ("USB-2", True), ("USB 2", True), ("USB2", True), ("USB#02", True),
        ("USB#3", False), ("USB#20", False), ("XUSB#2", False),
    ])
    def test_the_number_is_carried_with_any_separator(self, text, carried):
        assert rp.anchors_carried("on USB#2", text) is carried

    def test_the_hyphen_form_counts_in_capitals_only(self):
        assert rp.anchors_carried("Was RM-3 accessed?", "rm3 was accessed")
        assert not rp.anchors_carried("Was RM-3 accessed?", "RM-4 was accessed")
        assert rp.anchors_carried("the Windows-10 build", "Windows 11")
        assert rp.anchors_carried("on CORP-DC-01", "CORP-DC02")

    @pytest.mark.parametrize("named", [False, True])
    def test_a_belief_about_one_numbered_device_leaves_its_sibling_open(self, named):
        t = {"text": "Removable media — activity on USB#2, activity on USB#3.", "status": "open",
             "related_claim_ids": []}
        rp.ensure_parts(t)
        explicit = {"p1": ["C1"], "p2": ["C1"]} if named else None
        assert rp.assign(t, {"C1": self.USB3}, ["C1"], explicit=explicit, lenient=True) == ["p2"]

    @pytest.mark.parametrize("named", [False, True])
    def test_a_value_part_takes_no_value_from_its_siblings_belief(self, named):
        t = {"text": "Removable media — the serial number of USB#2, the serial number of USB#3.",
             "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        node = _node("C1", "USB#3 (serial 1234567890AB) was attached to CORP-WS01 on 2031-03-04.")
        explicit = {"p1": ["C1"], "p2": ["C1"]} if named else None
        assert rp.assign(t, {"C1": node}, ["C1"], explicit=explicit, lenient=True) == ["p2"]

    def test_a_kinds_own_name_is_no_numbered_name(self):
        assert rp.anchors_carried("the SHA-256 of the dropper", "The dropper hashes to 3f2a...")

    def test_a_yes_no_part_reads_the_number_in_the_clause(self):
        t = {"text": "Removable media — whether files were copied to USB#2.", "status": "open",
             "related_claim_ids": []}
        rp.ensure_parts(t)
        assert rp.assign(t, {"C1": self.USB3}, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == []
        usb2 = _node("C2", "Files were copied to USB #2 at 2031-03-04 10:00 UTC.")
        assert rp.assign(t, {"C2": usb2}, ["C2"], explicit={"p1": ["C2"]}, lenient=True) == ["p1"]


def test_a_yes_no_part_is_answered_by_a_lead_that_asserts_it_despite_a_trailing_caveat():
    # "encrypted" and "encryption" share a stem; the caveat after "; " is no gap.
    t = {"text": "Ransomware — was the share encrypted?", "status": "open", "related_claim_ids": []}
    rp.ensure_parts(t)
    node = _node("C1", "Encryption of the share began at 2031-01-01 10:00 UTC; the ransom note could not "
                       "be recovered.")
    assert rp.assign(t, {"C1": node}, ["C1"], lenient=True) == ["p1"]


class TestPartsWithNoWordsOfTheirOwn:
    """A part with no words of its own ("How", "why", "for each") is judged
    against the request's text: a linked belief through its lead, one the
    analyst named for the part through any clause. A bare question word
    typed by itself still needs its value read, a standard sub-question
    never reads the request, and record-time linking closes none of them."""

    @staticmethod
    def _task(text):
        return {"text": text, "parts": rp.split_request(text)}

    @staticmethod
    def _part(task, text):
        return next(p for p in task["parts"] if p["text"] == text)

    def test_the_tail_names_a_part_whose_core_is_only_a_presence_verb(self):
        assert rp.part_words("Which accounts were used for lateral movement") == {"lateral", "movement"}
        assert rp.part_words("the account used") == set()

    def test_sibling_parts_stay_apart(self):
        q = "Which accounts were used for lateral movement, and which for exfiltration?"
        nodes = {"C1": _node("C1", "svc_backup was used for exfiltration of the finance share over SFTP."),
                 "C2": _node("C2", "jane.doe was used for lateral movement to CORP-WS02 over RDP.")}
        task = self._task(q)
        part = self._part(task, "Which accounts were used for lateral movement")
        rp.assign(task, nodes, ["C1"], explicit={part["id"]: ["C1"]}, lenient=True)
        assert part["status"] == "open"
        rp.assign(task, nodes, ["C2"], explicit={part["id"]: ["C2"]}, lenient=True)
        assert part["status"] == "answered"

    def test_a_named_belief_answers_why_through_a_later_clause(self):
        q = "Which accounts were used for lateral movement, and why?"
        reason = _node("C1", "The finance share was reachable from every workstation; jane.doe was used "
                             "for lateral movement because its password was reused on each of them.")
        task = self._task(q)
        why = self._part(task, "why")
        rp.assign(task, {"C1": reason}, ["C1"], explicit={why["id"]: ["C1"]}, lenient=True)
        assert why["status"] == "answered" and why["bound_by"] == "analyst"

    def test_a_gap_or_an_unrelated_belief_does_not_answer_it(self):
        q = "Which accounts were used for lateral movement, and why?"
        nodes = {"G": _node("G", "The Security logs of CORP-WS02 were not examined for lateral movement."),
                 "U": _node("U", "Backups of the finance share were last written in 2030.")}
        task = self._task(q)
        why = self._part(task, "why")
        for cid in nodes:
            rp.assign(task, nodes, [cid], explicit={why["id"]: [cid]}, lenient=True)
            assert why["status"] == "open", cid

    def test_record_time_linking_closes_no_bare_part(self):
        q = "How and when did the attacker reach CORP-WS01?"
        nodes = {"C1": _node("C1", "The attacker logged on to CORP-WS01 over RDP from 203.0.113.7.")}
        task = self._task(q)
        rp.assign(task, nodes, ["C1"])
        assert self._part(task, "How")["status"] == "open"
        rp.assign(task, nodes, ["C1"], lenient=True)
        assert self._part(task, "How")["status"] == "answered"

    def test_a_bare_question_word_needs_its_value(self):
        q = "Which accounts were used for lateral movement, and when?"
        task = self._task(q)
        when = self._part(task, "when")
        no_time = _node("C1", "jane.doe was used for lateral movement to CORP-WS02 over RDP.")
        rp.assign(task, {"C1": no_time}, ["C1"], explicit={when["id"]: ["C1"]}, lenient=True)
        assert when["status"] == "open"
        timed = _node("C2", "jane.doe was used for lateral movement to CORP-WS02 on 2031-03-04 at 10:12 UTC.")
        rp.assign(task, {"C2": timed}, ["C2"], explicit={when["id"]: ["C2"]}, lenient=True)
        assert when["status"] == "answered"

    def test_a_standard_part_never_reads_the_umbrella_request(self):
        q = "How did the attacker gain initial access to CORP-WS01?"
        task = {"text": q, "parts": rp.standard_parts(q, [])}
        used = self._part(task, "the account used")
        belief = _node("C1", "The attacker gained initial access to CORP-WS01 over RDP from 203.0.113.7.",
                       host="CORP-WS01")
        rp.assign(task, {"C1": belief}, ["C1"], explicit={used["id"]: ["C1"]}, lenient=True)
        assert used["status"] == "open"


class TestTypingByTheAskedPhrase:
    def test_where_asks_for_a_thing_no_one_kind_names(self):
        part = rp.split_request("Entry — where was the first workstation breached.")[0]
        assert (part["type"], part["typed_by"]) == ("name", "question")
        bare = rp.split_request("Logon — when and where.")
        assert [(p["text"], p["type"], p["typed_by"]) for p in bare] == [
            ("when", "datetime", "question"), ("where", "name", "question")]
        assert rp._needs_read_value(bare[1])      # no words of its own: its value must be read

    @pytest.mark.parametrize("item", [
        "should the operators rebuild every server or only the breached ones",
        "do any accounts show misuse",
        "müssen die Betreiber jeden Server neu aufsetzen",
    ])
    def test_a_modal_before_its_subject_opens_a_decision_question(self, item):
        part = rp.split_request(f"Response — {item}.")[0]
        assert (part["type"], part["typed_by"], part["kind"]) == ("yes_no", "question", "value")

    @pytest.mark.parametrize("item, kind", [("May logons on the DC", "name"), ("Will Roe's account", "account")])
    def test_a_modal_word_before_anything_else_opens_none(self, item, kind):
        assert rp.split_request(f"Scope — {item}.")[0]["type"] == kind

    @pytest.mark.parametrize("name", ["DO-2", "MAY-4"])
    def test_a_numbered_name_that_reads_like_an_opener_keeps_its_number(self, name):
        part = f"the export on {name}"
        assert not rp.anchors_carried(part, "the export on another box")
        assert rp.anchors_carried(part, f"the export on {name.replace('-', ' ')}")

    def test_a_kinds_own_name_is_still_no_numbered_name(self):
        assert rp.anchors_carried("the SHA-256 of the image", "the hash of the image")

    def test_a_kind_word_outside_the_asked_phrase_types_no_kind(self):
        parts = rp.split_request("Chat client — the chat user settings and the logged channels.")
        assert (parts[0]["type"], parts[0]["typed_by"]) == ("list", "table")
        one = rp.split_request("Access — which domain controller was rebuilt.")[0]
        assert (one["type"], one["typed_by"]) == ("name", "table")
        # a how part with a kind word in its tail is the same part without one
        how = rp.split_request("Path — how did the intruder reach the domain controller.")[0]
        plain = rp.split_request("Path — how did the intruder get in.")[0]
        assert (how["type"], how["typed_by"]) == (plain["type"], plain["typed_by"]) == ("name", "default")

    def test_an_instruction_verb_is_stripped_with_its_particle(self):
        assert rp.top_level_items("Find out which account was used.") == ["which account was used"]
        assert rp.top_level_items("Document which accounts were used.") == ["which accounts were used"]
        assert rp.top_level_items("Document metadata of the plan.") == ["Document metadata of the plan"]
        assert rp.top_level_items("Search for the clerk's web-mail address.") == ["the clerk's web-mail address"]
        assert rp.split_request("Look at the IP addresses used for the transfer.")[0]["type"] == "ip"

    def test_a_sub_item_is_typed_as_the_same_words_at_top_level(self):
        kids = ["Determine which hosts were reached", "Establish how many accounts were created",
                "Find out which account was used"]
        parts = rp.split_request("Scope of the intrusion", kids)
        assert [(p["text"], p["type"]) for p in parts] == list(zip(kids, ["host", "count", "account"]))
        assert [rp.split_request(k + ".")[0]["type"] for k in kids] == ["host", "count", "account"]
        assert av.asks_many(kids[0]) and not av.asks_many(kids[2])


class TestAnOlderSplitIsRetypedInPlace:
    TEXT = "Review — which account lockouts left traces; whether the backup server was reached."

    def _stored(self):
        """The task as an older split version typed and answered it: p1 by
        its modifier, with a value of that kind; p2 open."""
        task = {"text": self.TEXT, "status": "partial", "related_claim_ids": ["C1", "C2"]}
        rp.ensure_parts(task)
        task["parts"][0].update(type="account", typed_by="table", status="answered", claim_ids=["C1"],
                                value="CORP\\jane.doe", closed_by="analyst")
        task["parts_version"] = "det-1"
        return task

    def test_a_retyped_part_loses_a_wrong_kind_value_and_keeps_its_answer(self):
        import json
        task = self._stored()
        assert not rp.ensure_parts(task)          # the text stands: no re-split, no fresh parts
        assert rp.retype_parts(task)
        p1, p2 = task["parts"]
        assert (p1["type"], p1["value"], p1["status"], p1["claim_ids"], p1["closed_by"]) == (
            "list", "", "answered", ["C1"], "analyst")
        assert (p2["type"], p2["status"]) == ("yes_no", "open")
        assert task["parts_version"] == rp.SPLIT_VERSION == "det-2"
        before = json.dumps(task, sort_keys=True)
        assert not rp.retype_parts(task) and json.dumps(task, sort_keys=True) == before

    def test_a_type_that_stands_keeps_its_value_and_only_the_splits_parts_are_touched(self):
        task = {"text": "Network — the delivery IP and the C2 IP.", "status": "open"}
        rp.ensure_parts(task)
        task["parts"][0].update(status="answered", value="203.0.113.10", claim_ids=["C1"])
        task["parts"].append({"id": "s1", "text": "persistence", "type": "path", "kind": "standard", "status": "open",
                              "claim_ids": [], "value": "", "limitation": {}, "host": "CORP-WS01"})
        task["parts"].append({"id": "p9", "text": "a part the split does not give", "type": "account",
                              "kind": "value", "status": "open", "claim_ids": [], "value": "", "limitation": {}})
        task["parts_version"] = "det-1"
        assert rp.retype_parts(task)
        assert task["parts"][0]["value"] == "203.0.113.10" and task["parts"][0]["type"] == "ip"
        assert [p["type"] for p in task["parts"][2:]] == ["path", "account"]

    def test_a_split_that_is_not_the_deterministic_one_is_left_alone(self):
        task = self._stored()
        task["parts_source"] = "model"
        assert not rp.retype_parts(task) and task["parts"][0]["type"] == "account"

    def test_a_named_belief_listing_several_values_answers_a_plural_part_by_the_link(self):
        t = {"text": "Theft — which files were taken.", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        nodes = {"C1": _node("C1", "The intruder took a.docx, b.xlsx and c.pdf.")}
        assert rp.assign(t, nodes, ["C1"], lenient=True) == []           # a link alone answers nothing
        assert rp.assign(t, nodes, ["C1"], explicit={"p1": ["C1"]}, lenient=True) == ["p1"]
        assert (t["parts"][0]["value"], t["parts"][0]["bound_by"]) == ("", "analyst")
        one = {"text": "Network — the C2 IP.", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(one)
        nodes = {"C2": _node("C2", "Beacons went to 203.0.113.5 and 203.0.113.9.")}
        assert rp.assign(one, nodes, ["C2"], explicit={"p1": ["C2"]}, lenient=True) == []   # one is asked: which?

    def test_only_a_kind_whose_value_is_printed_lists_several(self, monkeypatch):
        monkeypatch.setattr(av, "explicit_candidates", lambda *a, **k: [("x", "a"), ("y", "b")])
        node = _node("C1", "Alpha Tool and Beta Tool ran on CORP-WS01 and CORP-WS02.")
        assert av.asks_many("which tools ran") and av.asks_many("which hosts ran it")
        assert not rp._lists_several({"text": "which tools ran", "type": "name"}, "", node, ())
        assert rp._lists_several({"text": "which hosts ran it", "type": "host"}, "", node, ())

    def test_a_partitive_that_selects_one_is_not_answered_by_a_listing(self):
        node = _node("C1", "Interactive logons of the intruder appear on CORP-WS01, CORP-WS02 and CORP-FS01.")
        hosts = ("CORP-WS01", "CORP-WS02", "CORP-FS01")
        for text, several in (("Which of the hosts was breached first", False),
                              ("Which one of the hosts was breached first", False),
                              ("Which host was breached first", False),
                              ("Which of the hosts within the DMZ was breached first", False),
                              ("Which of the hosts next to the DC was breached first", False),
                              ("Which of the hosts that were breached was wiped", False),
                              ("Which of the hosts shows that the malware ran", False),
                              ("Which of the hosts within the DMZ were breached", True),
                              ("Which of the hosts were breached", True)):
            assert rp._lists_several({"text": text, "type": "host"}, "", node, hosts) is several, text
        t = {"text": "Entry — which of the hosts was breached first.", "status": "open", "related_claim_ids": []}
        rp.ensure_parts(t)
        assert [p["type"] for p in t["parts"]] == ["host"]
        assert rp.assign(t, {"C1": node}, ["C1"], explicit={"p1": ["C1"]}, lenient=True, known_hosts=hosts) == []



class TestWeakAnswers:
    """An answered part whose answer no current belief at or above the
    answer floor carries. A reader: the bound belief's tier and, for a part
    with a printed value, every linked belief that states that value."""

    @staticmethod
    def _n(nid, statement, tier, **kw):
        return {**_node(nid, statement, **kw), "confidence": tier}

    @staticmethod
    def _part(pid="p1", type_="ip", value="203.0.113.5", ids=("C1",), **kw):
        return {"id": pid, "text": "the address the beacon connected to", "type": type_, "kind": "value",
                "status": "answered", "claim_ids": list(ids), "value": value, "limitation": {}, **kw}

    @staticmethod
    def _task(parts, links=("C1",)):
        return {"id": "task-0001", "text": "Which IP address did the beacon connect to?", "status": "answered",
                "parts": parts, "related_claim_ids": list(links)}

    def _weak(self, task, nodes):
        return [(pid, n["id"]) for pid, n in rp.weak_answers(task, nodes)]

    @pytest.mark.parametrize("tier,weak", [("UNCONFIRMED", True), ("SUSPECTED", True), ("LIKELY", False),
                                           ("CONFIRMED", False)])
    def test_the_floor_is_likely(self, tier, weak):
        nodes = {"C1": self._n("C1", "The beacon connected to 203.0.113.5.", tier)}
        assert self._weak(self._task([self._part()]), nodes) == ([("p1", "C1")] if weak else [])
        assert rp.ANSWER_FLOOR == "LIKELY"

    def test_a_linked_belief_at_the_floor_stating_the_printed_value_carries_the_answer(self):
        nodes = {"C1": self._n("C1", "The beacon may have connected to 203.0.113.5.", "SUSPECTED"),
                 "C2": self._n("C2", "Firewall row: 10.0.0.5 -> 203.0.113.5:443 at 2031-03-04 10:12.", "CONFIRMED",
                               kind="observation")}
        task = self._task([self._part()], links=("C1", "C2"))
        assert self._weak(task, nodes) == []
        # nothing is stored and no part changes: the part stays bound as it was
        assert task["parts"][0]["claim_ids"] == ["C1"]
        # the same belief below the floor carries nothing
        nodes["C2"]["confidence"] = "SUSPECTED"
        assert self._weak(task, nodes) == [("p1", "C1")]
        # and a belief that is not linked to the task is not read
        nodes["C2"]["confidence"] = "CONFIRMED"
        assert self._weak(self._task([self._part()], links=("C1",)), nodes) == [("p1", "C1")]

    @pytest.mark.parametrize("statement", [
        "CORP-WS01 (10.0.0.5) ran the beacon; it connected to 203.0.113.9.",     # another value of the kind
        "The beacon did not connect to 203.0.113.5.",                             # negated
        "No connection to 203.0.113.5 was found in the firewall log.",            # absence
        "The firewall log was not examined for 203.0.113.5.",                     # gap
        "The beacon never reached 203.0.113.5; it connected to 203.0.113.9.",     # negated clause, other value beside
    ])
    def test_a_stronger_linked_belief_that_does_not_state_the_value_clears_nothing(self, statement):
        nodes = {"C1": self._n("C1", "The beacon may have connected to 203.0.113.5.", "SUSPECTED"),
                 "C2": self._n("C2", statement, "CONFIRMED")}
        assert self._weak(self._task([self._part()], links=("C1", "C2")), nodes) == [("p1", "C1")]

    @pytest.mark.parametrize("part", [
        {"type_": "yes_no", "value": ""},                               # yes/no
        {"type_": "relation", "value": "", "kind": "relation"},        # relation
        {"type_": "ip", "value": "", "bound_by": "analyst"},           # an analyst link with no read value
        {"type_": "name", "value": ""},                                 # a name is not printed
    ])
    def test_a_part_with_no_printed_value_reads_its_bound_belief_alone(self, part):
        nodes = {"C1": self._n("C1", "Data may have left CORP-WS01 for 203.0.113.5.", "SUSPECTED"),
                 "C2": self._n("C2", "Data left CORP-WS01 for 203.0.113.5 (2.1 GB).", "CONFIRMED")}
        assert self._weak(self._task([self._part(**part)], links=("C1", "C2")), nodes) == [("p1", "C1")]
        # bound to the stronger one it is not listed
        assert self._weak(self._task([self._part(ids=("C2",), **part)], links=("C1", "C2")), nodes) == []

    def test_only_answered_parts_with_a_current_belief_are_read(self):
        nodes = {"C1": self._n("C1", "The beacon may have connected to 203.0.113.5.", "SUSPECTED"),
                 "C0": self._n("C0", "The beacon may have connected to 203.0.113.5.", "SUSPECTED", status="superseded")}
        parts = [self._part("p1", kind="umbrella"),                       # follows its standard parts
                 self._part("p2", ids=("C0",)),                           # its belief is gone: clear_gone's
                 {**self._part("p3", ids=()), "status": "open"},
                 {**self._part("p4", ids=()), "status": "limited"},
                 self._part("p5")]
        assert self._weak(self._task(parts), nodes) == [("p5", "C1")]

    def test_a_task_without_parts_reads_its_links(self):
        nodes = {"C1": self._n("C1", "The beacon may have connected to 203.0.113.5.", "UNCONFIRMED"),
                 "C2": self._n("C2", "The beacon may have connected to 203.0.113.5.", "SUSPECTED"),
                 "C3": self._n("C3", "The beacon connected to 203.0.113.5.", "LIKELY")}
        assert self._weak(self._task([], links=("C1", "C2")), nodes) == [("", "C2")]      # the strongest link
        assert self._weak(self._task([], links=("C1", "C2", "C3")), nodes) == []
        assert self._weak(self._task([], links=()), nodes) == []


class TestARebindKeepsARestatedValue:
    """An answered part bound again (a successor, a belief named for it):
    a belief that restates the printed value keeps it; the binder's own
    read decides only where it does not."""
    Q = "Which IP address did the beacon connect to?"
    FIRST = "The beacon on CORP-WS01 may have connected to 203.0.113.5."
    BOTH = "Firewall rows show CORP-WS01 (10.0.0.5) connected to 203.0.113.5 on TCP 443 at 2031-03-04 10:12."
    PLAIN = "A TCP 443 session from 10.0.0.5 reached the outside address 203.0.113.5 at 2031-03-04 10:12."

    def _answered(self, analyst):
        t = {"text": self.Q, "parts": rp.split_request(self.Q)}
        nodes = {"C1": _node("C1", self.FIRST)}
        assert rp.assign(t, nodes, ["C1"], explicit={"p1": ["C1"]} if analyst else None) == ["p1"]
        assert t["parts"][0]["value"] == "203.0.113.5"
        if analyst:
            t["parts"][0]["closed_by"] = "analyst"       # as update_task stamps a close that names C1
        return t, nodes

    @pytest.mark.parametrize("analyst", [True, False])
    @pytest.mark.parametrize("statement", [BOTH, PLAIN])
    def test_a_successor_that_restates_the_value_keeps_it_whoever_closed_the_part(self, analyst, statement):
        t, nodes = self._answered(analyst)
        # read as for an open part, neither statement gives the answer
        fresh = {"text": self.Q, "parts": rp.split_request(self.Q)}
        rp.assign(fresh, {"C2": _node("C2", statement)}, ["C2"], explicit={"p1": ["C2"]}, lenient=True)
        assert fresh["parts"][0]["value"] != "203.0.113.5"
        nodes["C1"]["status"] = "superseded"
        nodes["C2"] = _node("C2", statement)
        assert rp.carry(t, "C1", "C2", nodes) == ["p1"]
        p1 = t["parts"][0]
        assert (p1["status"], p1["claim_ids"], p1["value"]) == ("answered", ["C2"], "203.0.113.5")
        assert p1.get("closed_by") == ("analyst" if analyst else None) and "bound_by" not in p1

    @pytest.mark.parametrize("statement,after", [
        # the clause that carries the part's words states another address: a correction
        ("The beacon on CORP-WS01 connected to 198.51.100.7; 203.0.113.5 was the resolver it asked first.",
         ("answered", "198.51.100.7")),
        # the part's clause says the value is not there; the address elsewhere restates nothing
        ("The address the beacon connected to could not be established; 203.0.113.5 was the resolver.",
         ("open", "")),
        ("The beacon on CORP-WS01 did not connect to 203.0.113.5.", ("open", "")),
    ])
    def test_a_successor_that_does_not_restate_it_is_read_as_before(self, statement, after):
        t, nodes = self._answered(True)
        nodes["C1"]["status"] = "superseded"
        nodes["C2"] = _node("C2", statement)
        rp.carry(t, "C1", "C2", nodes)
        assert (t["parts"][0]["status"], t["parts"][0]["value"]) == after

    def test_a_restating_belief_is_taken_before_another_named_one_and_only_with_a_stored_value(self):
        t, nodes = self._answered(True)
        nodes["C2"] = _node("C2", "The beacon on CORP-WS01 connected to 198.51.100.7.")
        nodes["C3"] = _node("C3", self.BOTH)
        t["parts"][0]["status"] = "open"
        rp.assign(t, nodes, ["C2", "C3"], explicit={"p1": ["C2", "C3"]}, lenient=True, only={"p1"},
                  stored={"p1": "203.0.113.5"})
        assert (t["parts"][0]["claim_ids"], t["parts"][0]["value"]) == (["C3"], "203.0.113.5")
        t["parts"][0]["status"] = "open"
        rp.assign(t, nodes, ["C2", "C3"], explicit={"p1": ["C2", "C3"]}, lenient=True, only={"p1"})
        assert (t["parts"][0]["claim_ids"], t["parts"][0]["value"]) == (["C2"], "198.51.100.7")

    def test_the_belief_the_part_is_bound_to_is_no_confirmation_of_its_own_value(self):
        """Named again beside another belief it is not taken ahead of it: a
        correction named first holds, the order decides as for an open part.
        In its own turn it reads as the value it gave, also where an open
        read of its statement gives another (a row with two addresses), so
        naming it again changes nothing."""
        def named(bound, ids):
            t, nodes = self._answered(True)
            nodes.update(C2=_node("C2", "The beacon on CORP-WS01 connected to 198.51.100.7."),
                         C3=_node("C3", self.BOTH))
            p1 = t["parts"][0]
            p1["claim_ids"] = [bound]
            p1["status"] = "open"                        # as the part loop reopens a part named again
            rp.assign(t, nodes, ids, explicit={"p1": ids}, lenient=True, only={"p1"}, stored={"p1": "203.0.113.5"})
            return p1["status"], p1["claim_ids"], p1["value"]
        assert named("C1", ["C2", "C1"]) == ("answered", ["C2"], "198.51.100.7")
        assert named("C1", ["C1", "C2"]) == ("answered", ["C1"], "203.0.113.5")
        # another belief that restates the value is taken in either order
        assert named("C1", ["C1", "C3"]) == named("C1", ["C3", "C1"]) == ("answered", ["C3"], "203.0.113.5")
        # bound to the belief worded as the row reads
        assert named("C3", ["C3"]) == ("answered", ["C3"], "203.0.113.5")
        assert named("C3", ["C2", "C3"]) == ("answered", ["C2"], "198.51.100.7")
        assert named("C3", ["C3", "C2"]) == ("answered", ["C3"], "203.0.113.5")

"""Answers to questions, and names for findings.

A belief that lists what was never looked at (an "absence hypothesis"
naming unexamined evidence categories) is a statement about the
investigation, not about the case. The rule under test is that such a
statement can qualify an answer but may never be one.
"""
from __future__ import annotations

import httpx
import pytest

from core import answer_synthesis as syn
from core import providers

@pytest.fixture(autouse=True)
def _todays_answer_path(monkeypatch):
    """This module pins the answer path before the composer: the scaffold,
    the prose pass, the conclusion lead (ATLAS_ANSWER_COMPOSE=0)."""
    monkeypatch.setenv("ATLAS_ANSWER_COMPOSE", "0")


GAP_CLAIM = {
    "id": "C0006", "confidence": "SUSPECTED", "status": "new",
    "statement": ("Absence hypothesis (H0004) lists 5 evidence categories "
                  "left unexamined for data exfiltration: (1) CORP-DC01 "
                  "System and Application EVTX, (2) removable media and USB "
                  "artifacts."),
}
STAGING_CLAIM = {
    "id": "C0007", "confidence": "SUSPECTED", "status": "new",
    "host": "CORP-SRV01",
    "statement": ("7-Zip installer (7z-x64.exe, 1,500,000 bytes) found "
                  "in Downloads on CORP-SRV01. This archiving tool could be "
                  "used for data staging before exfiltration."),
}
FIREWALL_CLAIM = {
    "id": "C0004", "confidence": "UNCONFIRMED", "status": "new",
    "statement": ("Firewall logs contain only internal management traffic. "
                  "No external destination IPs and no outbound data transfers "
                  "visible."),
}


class TestClassification:
    def test_unexamined_evidence_is_a_gap_not_a_finding(self):
        assert syn.classify_statement(GAP_CLAIM["statement"]) == syn.GAP

    def test_an_assertion_is_affirmative(self):
        assert syn.classify_statement(STAGING_CLAIM["statement"]) == syn.AFFIRMATIVE

    def test_a_negative_result_is_an_absence_not_a_gap(self):
        """'We looked and it is not there' is a finding; 'we never looked'
        is not. Conflating them lets a gap pose as an answer."""
        assert syn.classify_statement(FIREWALL_CLAIM["statement"]) == syn.ABSENCE
        assert syn.classify_statement(
            "Standard Windows artifacts are absent from CORP-SRV01") == syn.ABSENCE


class TestAGapIsReadInTheLeadClause:
    """The lead clause carries the assertion: a caveat after "; " is no gap,
    unless the lead reports the examination that left it open."""

    @pytest.mark.parametrize("statement, kind", [
        ("Encryption of the share began at 2031-01-01 10:00 UTC; the ransom note could not be recovered.",
         syn.AFFIRMATIVE),
        ("Rclone copied the share to 203.0.113.9; the browser history was not parsed.", syn.AFFIRMATIVE),
        ("The attacker mounted the share; the SMB logs were not reviewed.", syn.AFFIRMATIVE),
        ("The System hive was mounted; its ShimCache could not be parsed.", syn.GAP),
        ("Three categories were examined; two remain unexamined.", syn.GAP),
        ("No evidence of exfiltration was found; the proxy logs were not examined.", syn.GAP),
        ("No evidence of exfiltration was found; the proxy logs were read in full.", syn.ABSENCE),
        ("The host was scanned from 10.0.0.5; the scanner binary could not be recovered.", syn.AFFIRMATIVE),
    ])
    def test_the_lead_decides(self, statement, kind):
        assert syn.classify_statement(statement) == kind

    @pytest.mark.parametrize("statement", [
        "The registry has not been examined.", "The pagefile was never inspected.",
        "The origin cannot be determined from the logs.", "The browser history couldn't be read.",
        "The deleted files were not recovered.", "Analysis of the pagefile is pending.",
        "Review of the pagefile is still pending.",
        "Pending further analysis, the account is treated as compromised.",
        "Die Herkunft konnte nicht ermittelt werden.", "Der Speicherauszug wurde noch nicht ausgewertet.",
        "Die Auswertung der Browserdaten steht noch aus.",
    ])
    def test_an_examination_left_undone_is_a_gap(self, statement):
        assert syn.classify_statement(statement) == syn.GAP

    @pytest.mark.parametrize("statement", [
        "A scheduled task with a pending reboot was created.", "The document was not opened.",
        "Die Analyse aus dem Image zeigt einen Dienst.",
    ])
    def test_an_act_or_a_bare_pending_is_no_gap(self, statement):
        assert syn.classify_statement(statement) != syn.GAP


class TestAnswerSynthesis:
    def test_a_gap_never_leads_the_answer(self):
        a = syn.synthesize_answer(
            "Are there signs of Data Exfiltration?",
            [GAP_CLAIM, STAGING_CLAIM, FIREWALL_CLAIM])
        assert not a["text"].startswith("Absence hypothesis")
        assert "7-Zip" in a["text"]
        assert a["gaps"], "the gap is kept, as a stated limitation"
        assert "limited" in a["text"]

    def test_an_indication_is_not_a_verdict(self):
        """"Any exfiltration?" asks yes or no; a staging tool that merely
        could serve exfiltration is an indication, said as one."""
        a = syn.synthesize_answer("Any exfiltration?", [STAGING_CLAIM])
        assert a["verdict"] == "Possible indicators, weakly supported"
        assert a["text"].startswith("Indications only") and "7-Zip" in a["text"]
        assert a["lead"].startswith("Indications only")

    def test_only_negative_evidence_yields_a_negative_verdict(self):
        a = syn.synthesize_answer("Any exfiltration?", [FIREWALL_CLAIM])
        assert a["verdict"] == "No supporting evidence found"

    def test_only_gaps_is_reported_as_not_established(self):
        a = syn.synthesize_answer("Any exfiltration?", [GAP_CLAIM])
        assert "Not established" in a["verdict"]
        assert syn.answer_is_only_gaps(a)

    def test_no_claims_is_not_an_answer(self):
        a = syn.synthesize_answer("What happened?", [])
        assert a["verdict"] == "Not answered"
        assert not syn.answer_is_only_gaps(a)

    def test_withdrawn_beliefs_are_excluded(self):
        dead = dict(STAGING_CLAIM, status="withdrawn")
        assert syn.synthesize_answer("q", [dead])["verdict"] == "Not answered"

    def test_hosts_and_timespan_are_surfaced(self):
        claim = dict(STAGING_CLAIM,
                     evidence=[{"timestamp": "2031-02-04T12:00:00Z"},
                               {"timestamp": "2031-02-04T18:30:00Z"}])
        a = syn.synthesize_answer("q", [claim])
        assert a["hosts"] == ["CORP-SRV01"]
        assert "2031-02-04 12:00:00 UTC" in a["timespan"]


class TestHeadline:
    def test_a_headline_is_a_name_not_the_whole_statement(self):
        h = syn.headline(
            "Encrypted file notes.txt.locked (11,000 bytes) found in the "
            "root directory of CORP-SRV01. The .locked extension is "
            "consistent with ransomware file encryption. SHA256: 0f1e2d…")
        assert h.startswith("Encrypted file notes.txt.locked")
        assert "SHA256" not in h
        assert len(h) <= syn.MAX_HEADLINE + 1

    def test_a_headline_does_not_end_on_a_dangling_verb(self):
        h = syn.headline(
            "CORP-DC01 MFT timeline shows: root directory modified Feb 4 "
            "12:10, $Recycle.Bin modified Feb 4 12:00, the EDR sensor driver "
            "installed and many further entries besides these ones here")
        assert not h.rstrip("…").endswith("shows")

    def test_headlines_are_stable(self):
        s = "Credential-dumping driver installed as a kernel service on CORP-SRV01."
        assert syn.headline(s) == syn.headline(s)

    def test_empty_in_empty_out(self):
        assert syn.headline("") == ""


SCAFFOLD = {
    "text": "Ransomware was found on CORP-SRV01.",
    "points": ["Ransomware on CORP-SRV01"],
    "hosts": ["CORP-SRV01"],
    "timespan": "2031-02-04 12:00 → 2031-02-05 09:00",
    "verdict": "Indicators found",
    "confidence": "LIKELY",
    "gaps": [],
    "supporting": [{"id": "C0001", "status": "new", "confidence": "LIKELY"}],
}
# The scaffold the prose pass works on: the renderer's lead sentence and
# the supporting headline the model may carry under it.
LEAD = "Ransomware was found on CORP-SRV01."
SUPPORT = "The svc.backup01 account dropped the ransom note at 2031-02-04 12:00 UTC"
LEAD_SCAFFOLD = {
    "text": f"{LEAD} {SUPPORT}.",
    "lead": LEAD,
    "points": ["Ransomware on CORP-SRV01", SUPPORT],
    "hosts": ["CORP-SRV01"],
    "timespan": "2031-02-04 12:00 → 2031-02-05 09:00",
    "verdict": "Lead finding",
    "confidence": "LIKELY",
    "gaps": [],
    "supporting": [{"id": "C0001", "status": "new", "confidence": "LIKELY"}],
}
GOOD_PROSE = "The svc.backup01 account dropped the ransom note at 2031-02-04 12:00 UTC."


class _Provider:
    name = "llmhub"
    model = "a-model"
    base_url = "https://endpoint.example/v1"
    api_key = "k"
    key_missing = False


class _NoKeyProvider:
    name = "llmhub"
    model = ""
    base_url = ""
    api_key = ""
    key_missing = True


def _chat_body(content="An answer.", finish="stop"):
    return {"choices": [{"message": {"role": "assistant", "content": content},
                         "finish_reason": finish}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5}}


class _Resp:
    def __init__(self, body, status=200):
        self._body, self.status_code, self.text = body, status, ""

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._body


@pytest.fixture
def llm_reply(monkeypatch, tmp_path):
    """Fake the transport under ``synthesize_answer_text`` the same way the
    report-section generator's own tests do."""
    captured: dict = {}
    monkeypatch.setattr(providers, "resolve", lambda *a, **k: _Provider())
    monkeypatch.setattr(providers, "role_name", lambda *a, **k: "llmhub")
    from agent import llm as _llm
    monkeypatch.setenv("ATLAS_LLM_COMPAT_CACHE", str(tmp_path / "compat.json"))
    _llm.clear_api_compat_cache(memory_only=True)

    def _post(url, json=None, headers=None, timeout=None):
        captured["body"] = json or {}
        return _Resp(captured.get("reply") or _chat_body())

    monkeypatch.setattr(httpx, "post", _post)
    return captured


class TestScaffoldFingerprint:
    def test_stable_for_an_identical_scaffold(self):
        assert (syn.scaffold_fingerprint(dict(SCAFFOLD))
               == syn.scaffold_fingerprint(dict(SCAFFOLD)))

    def test_changes_when_a_supporting_claim_changes_status(self):
        other = dict(SCAFFOLD, supporting=[
            {"id": "C0001", "status": "superseded", "confidence": "LIKELY"}])
        assert syn.scaffold_fingerprint(SCAFFOLD) != syn.scaffold_fingerprint(other)

    def test_changes_when_the_deterministic_text_changes(self):
        other = dict(SCAFFOLD, text="Something else entirely.")
        assert syn.scaffold_fingerprint(SCAFFOLD) != syn.scaffold_fingerprint(other)


class TestAnswerTextCache:
    def test_round_trip(self, tmp_path):
        syn._save_cache(tmp_path, {"task-1": {"text": "hello", "fingerprint": "abc"}})
        assert syn.cached_answer_text(tmp_path, "task-1", "abc") == "hello"

    def test_a_fingerprint_mismatch_is_a_miss(self, tmp_path):
        syn._save_cache(tmp_path, {"task-1": {"text": "hello", "fingerprint": "abc"}})
        assert syn.cached_answer_text(tmp_path, "task-1", "different") is None

    def test_no_cache_file_is_a_miss(self, tmp_path):
        assert syn.cached_answer_text(tmp_path, "task-1", "abc") is None


class TestGrounding:
    def test_text_built_only_from_scaffold_facts_passes(self):
        assert syn._grounded("On CORP-SRV01, ransomware was found.", SCAFFOLD)

    def test_a_host_shaped_token_not_in_the_scaffold_fails(self):
        assert not syn._grounded("CORP-DC02 was also affected.", SCAFFOLD)

    def test_an_invented_hash_fails(self):
        text = "The payload's hash is a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6."
        assert not syn._grounded(text, SCAFFOLD)


class TestSynthesizeAnswerText:
    def test_no_provider_configured_returns_the_deterministic_text(
            self, monkeypatch, tmp_path):
        monkeypatch.setattr(providers, "role_name", lambda *a, **k: "llmhub")
        monkeypatch.setattr(providers, "resolve", lambda *a, **k: _NoKeyProvider())
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_a_grounded_reply_is_returned_under_the_lead_and_then_served_from_cache(
            self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(content=GOOD_PROSE)
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == f"{LEAD} {GOOD_PROSE}"
        # The model saw the support, never the lead as something to write.
        sent = llm_reply["body"]["messages"][1]["content"]
        assert SUPPORT in sent and "first_sentence_already_written" in sent

        def _fail(*a, **k):
            raise AssertionError("must not call the LLM again — cache should hit")
        import httpx as _h
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(_h, "post", _fail)
            out2 = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out2 == out

    def test_an_ungrounded_reply_falls_back_to_deterministic(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(content="CORP-DC02 was compromised too.")
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_an_empty_reply_falls_back_to_deterministic(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(content="", finish="length")
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_a_truncated_reply_falls_back_to_deterministic(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(content="The svc.backup01 account dropped the", finish="length")
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_a_reply_that_states_a_relation_falls_back(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(
            content=GOOD_PROSE + " This proves the account and the ransomware are linked.")
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_a_scaffold_without_a_lead_or_with_only_the_lead_stays_deterministic(
            self, llm_reply, tmp_path):
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", SCAFFOLD)
        assert out == SCAFFOLD["text"] and "body" not in llm_reply
        only_lead = dict(LEAD_SCAFFOLD, points=["Ransomware on CORP-SRV01"], text=LEAD)
        out = syn.synthesize_answer_text(tmp_path, "task-2", "What happened?", only_lead)
        assert out == LEAD and "body" not in llm_reply

    def test_not_established_and_conclusion_leads_are_never_sent(self, llm_reply, tmp_path):
        ne = dict(LEAD_SCAFFOLD, verdict="Not established — no finding addresses this question directly",
                  lead="Not established — no finding addresses this question directly.",
                  text="Not established — no finding addresses this question directly. Related: Ransomware on CORP-SRV01.")
        assert syn.synthesize_answer_text(tmp_path, "task-3", "Which files?", ne) == ne["text"]
        cl = dict(LEAD_SCAFFOLD, conclusion_lead=True)
        assert syn.synthesize_answer_text(tmp_path, "task-4", "What happened?", cl) == cl["text"]
        assert "body" not in llm_reply

    def test_a_transport_error_falls_back_to_deterministic(self, monkeypatch, tmp_path):
        monkeypatch.setattr(providers, "resolve", lambda *a, **k: _Provider())
        monkeypatch.setattr(providers, "role_name", lambda *a, **k: "llmhub")

        def _boom(*a, **k):
            raise RuntimeError("network down")
        monkeypatch.setattr(httpx, "post", _boom)
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", SCAFFOLD)
        assert out == SCAFFOLD["text"]

    def test_no_deterministic_text_means_no_llm_call_at_all(self, tmp_path):
        def _boom(*a, **k):
            raise AssertionError("must not attempt a call with nothing to ground it in")
        empty = dict(SCAFFOLD, text="")
        assert syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", empty) == ""


class TestFirstSentence:
    """A full stop inside a title, an initial or an abbreviation is not the
    end of a sentence; a headline cut there loses the fact it carries."""

    def test_a_title_does_not_end_the_sentence(self):
        s = ("Intercepted capture (cap0042.pcap in Mr. Roe profile): victim device "
             "10.0.0.254. Captured session cookies.")
        assert syn.first_sentence(s) == (
            "Intercepted capture (cap0042.pcap in Mr. Roe profile): victim device 10.0.0.254.")
        assert "cap0042.pcap" in syn._plain_headline(s)

    def test_an_initial_and_an_abbreviation_stay_inside(self):
        assert syn.first_sentence("Files were copied by J. Smith at 10:00. Then deleted.") == \
            "Files were copied by J. Smith at 10:00."
        assert syn.first_sentence("approx. 5 files were staged. Then sent.") == \
            "approx. 5 files were staged."

    def test_a_lower_case_continuation_is_not_a_new_sentence(self):
        assert syn.first_sentence("the tool ran. and then it stopped. Next.") == \
            "the tool ran. and then it stopped."

    def test_an_ordinary_stop_still_ends_the_sentence(self):
        assert syn.first_sentence("Dc1.exe was found in the bin. Next line.") == \
            "Dc1.exe was found in the bin."
        assert syn.first_sentence("Logon from 10.0.0.111. Then a logoff.") == \
            "Logon from 10.0.0.111."


class TestCarries:
    """The written answer must carry the headlines' facts: a reply that only
    restates the question and the verdict is the scaffold said worse."""

    def test_a_reply_without_the_headlines_facts_does_not_carry(self):
        assert not syn._carries(
            "Indicators were found. No specific findings, hosts or time span are documented.",
            SCAFFOLD, "What happened?")

    def test_a_reply_naming_a_headline_entity_carries(self):
        assert syn._carries("Ransomware was found on CORP-SRV01.", SCAFFOLD, "What happened?")

    def test_a_reply_that_drops_the_headlines_only_entity_does_not(self):
        assert not syn._carries("Ransomware was found on the file server.", SCAFFOLD, "What happened?")

    def test_one_shared_common_word_is_coincidence_not_content(self):
        scaffold = dict(SCAFFOLD, points=[
            "Security.evtx on PC spans 2031-03-22 09:10:05 to 2031-03-25 17:44:12 (1,407 records)",
            "Nine LNK files in the Recent folders reference the confidential documents"])
        question = "Timeline - solicitation, staging, exfiltration and cover-up, in local time and UTC"
        assert not syn._carries(
            "Indicators were found. No specific hosts, time spans or supporting findings are established.",
            scaffold, question)
        assert syn._carries(
            "Security.evtx on the PC covers 2031-03-22 to 2031-03-25 and nine LNK files reference the documents.",
            scaffold, question)

    def test_words_the_question_itself_uses_do_not_count(self):
        scaffold = dict(SCAFFOLD, points=["System baseline from SYSTEM registry hive"])
        question = "Device and system baseline: operating system and install date"
        assert not syn._carries("Indicators were found in the system baseline.", scaffold, question)
        assert syn._carries("The registry hive gives the baseline.", scaffold, question)

    def test_no_headlines_or_no_facts_beyond_the_question_is_nothing_to_check(self):
        assert syn._carries("Anything.", dict(SCAFFOLD, points=[]), "What happened?")
        assert syn._carries("Indicators were found in the intercepted capture.",
                            dict(SCAFFOLD, points=["Intercepted capture"]),
                            "The intercepted capture - the file the sniffer produced")


class TestSynthesizeAnswerTextFaithfulness:
    def test_a_reply_that_drops_the_headlines_falls_back(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(
            content="Indicators were found. No specific findings, hosts or time span are documented.")
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == LEAD_SCAFFOLD["text"]

    def test_the_prompt_says_the_headlines_are_the_content(self, llm_reply, tmp_path):
        llm_reply["reply"] = _chat_body(content=GOOD_PROSE)
        syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        system = llm_reply["body"]["messages"][0]["content"]
        assert "carry each headline's facts" in system
        assert "no relation" in system and "do not repeat" in system


class TestMalwareQuestion:
    """A question about malware or viruses asks about malicious activity and
    is answered by a detection, not by every finding that names a file."""

    Q = "Malware - whether the machine carries viruses."

    def test_a_detection_speaks_to_it(self):
        assert syn.speaks_to(self.Q, "ClamAV detected Win.Trojan.Example-9 in helper.dll", strict=True)

    def test_findings_that_merely_name_files_or_tools_do_not(self):
        for s in ("Identity binding: NetScan scan.ini contains REGOWNER=John Roe",
                  "Hacking toolset on Desktop/Tools/: 12 shortcuts to attack tools",
                  "Recycle bin contains 2 deleted files: Dc1.exe, Dc2.exe"):
            assert not syn.speaks_to(self.Q, s, strict=True), s

    def test_a_tool_question_is_still_answered_by_the_tools(self):
        assert syn.speaks_to("Which tools were installed?", "nmap.exe and Wireshark installed", strict=True)

    def test_a_cached_reply_that_fails_the_checks_is_re_asked(self, llm_reply, tmp_path):
        fp = syn.scaffold_fingerprint(LEAD_SCAFFOLD)
        syn._save_cache(tmp_path, {"task-1": {
            "text": f"{LEAD} Indicators were found. No specific findings are documented.",
            "fingerprint": fp}})
        llm_reply["reply"] = _chat_body(content=GOOD_PROSE)
        out = syn.synthesize_answer_text(tmp_path, "task-1", "What happened?", LEAD_SCAFFOLD)
        assert out == f"{LEAD} {GOOD_PROSE}"
        assert syn.cached_answer_text(tmp_path, "task-1", fp) == out


class TestAnswerForTaskScaffold:
    """The answer projection hands the prose pass its own scaffold: the
    headlines, hosts and time span the deterministic text was built from.
    Without them the model was asked to rewrite an empty headline list."""

    GRAPH = {"nodes": {
        "C0001": {"id": "C0001", "kind": "claim", "status": "new", "confidence": "LIKELY",
                  "host": "CORP-SRV01", "temporal_qualifier": "2031-02-04T12:00:00Z",
                  "statement": "Ransomware note dropped on CORP-SRV01 by the svc.backup01 account at 2031-02-04 12:00:00 UTC."},
    }}
    TASK = {"id": "task-0001", "text": "What happened on the file server?", "status": "answered",
            "related_claim_ids": ["C0001"]}

    def test_the_projection_carries_headlines_hosts_and_timespan(self):
        ans = syn.answer_for_task(self.TASK, self.GRAPH)
        assert ans["has_answer"]
        assert ans["points"] and "Ransomware note dropped on CORP-SRV01" in ans["points"][0]
        assert ans["hosts"] == ["CORP-SRV01"]
        assert ans["timespan"]

    def test_the_prose_prompt_names_the_headlines(self):
        ans = syn.answer_for_task(self.TASK, self.GRAPH)
        prompt = syn._answer_user_prompt(self.TASK["text"], ans, "en")
        # One finding: it is the lead, written by the renderer and handed
        # to the model as context only; nothing is left to carry.
        assert "Ransomware note dropped on CORP-SRV01" in prompt
        assert '"first_sentence_already_written": "Ransomware note dropped' in prompt
        assert '"headlines": []' in prompt


class TestHeadlineKeepsTheFacts:
    """A statement written "Topic: the facts" is headed by the facts when
    the label names nothing the facts do not; a label that carries the
    only entity keeps its place; a sentence that fits is untouched."""

    def test_the_facts_after_a_label_colon_lead(self):
        st = ("Network identity of the notebook during the scanner setup: IP address "
              "10.0.0.111, NIC MAC 00005e005301 (00-00-5E-00-53-01) on the PCMCIA card")
        h = syn.headline(st)
        assert h.startswith("IP address 10.0.0.111") and "scanner" not in h

    def test_a_citation_used_as_a_label_yields_to_the_facts(self):
        st = ("capture2.log (2031-04-28 21:08 UTC): HTTP download of photo4.jpg from "
              "198.51.100.40 by the suspect host completed in one session of the capture")
        h = syn.headline(st)
        assert h.startswith("HTTP download of photo4.jpg") and "198.51.100.40" in h

    def test_a_label_that_carries_the_only_entity_keeps_its_place(self):
        st = ("D:\\Finance share listing of the quarter: the folder holds the quarterly "
              "reports and the budget spreadsheets for every month of the year and more")
        assert syn.headline(st).startswith("D:\\Finance share listing")

    def test_a_short_statement_is_unchanged(self):
        st = "Baseline OS versions: Windows Server 2012 R2 on DC01"
        assert syn.headline(st) == st


class TestRequestKindsAndUmbrellas:
    def test_the_kind_is_read_after_the_lead_label(self):
        assert syn.question_kind("Malware — whether the machine carries viruses.") == "yes_no"
        assert syn.question_kind("Baseline — both operating systems; the server's local time") == "what"
        assert syn.question_kind("Any exfiltration?") == "yes_no"
        assert syn.question_kind("Communication identities — which mail address was used?") == "enumeration"
        assert syn.request_body("**Network** — the delivery IP and the C2 IP.") == "the delivery IP and the C2 IP."
        assert syn.request_body("What happened on the hosts?") == "What happened on the hosts?"

    def test_a_question_before_a_colon_is_not_a_label(self):
        assert syn.question_kind("Is there evidence of lateral movement: yes or no?") == "yes_no"
        assert syn.question_kind("Which accounts were used: local or domain?") == "enumeration"
        assert syn.question_kind("Wurden Daten gestohlen: ja oder nein?", "de") == "yes_no"
        assert syn.request_body("Is there evidence of lateral movement: yes or no?").startswith("Is there")

    def test_an_umbrella_names_nothing_after_its_lead(self):
        assert syn.is_general_question("What happened on the Hosts?")
        assert syn.is_general_question("Summarize the incident")
        assert not syn.is_general_question(
            "Data theft timeline — the sauce file and the other sensitive files, plus last adversary contact.")
        assert not syn.is_general_question(
            "Timeline — solicitation → planning → staging → exfiltration → cover-up, in system-local time AND UTC")
        assert not syn.is_general_question(
            "Activity reconstruction & timeline — use the keylogger artefacts and file timestamps to bound the activity window")


class TestVerdictByKind:
    DIARY = {"id": "C1", "kind": "claim", "status": "new", "confidence": "CONFIRMED", "host": "USBKEY01",
             "statement": "Diary carved from the USB key contains the anti-forensics narrative."}
    FTP = {"id": "C2", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "",
           "statement": "FTP upload of photo images to the remote server appears in the network capture."}
    SAME = {"id": "C3", "kind": "claim", "status": "new", "confidence": "CONFIRMED", "host": "",
            "statement": ("photo1.jpg carved from the USB key is identical to the photo1.jpg uploaded in "
                          "the FTP session of the network capture (same MD5 sum).")}
    Q_LINK = "Cross-evidence link — prove the connection between USB content and network traffic."

    def test_a_relation_request_is_not_established_by_findings_that_state_no_link(self):
        a = syn.synthesize_answer(self.Q_LINK, [self.DIARY, self.FTP])
        assert a["verdict"].startswith("Not established")
        assert a["text"].startswith("Not established") and "Related:" in a["text"]
        assert a["lead"].startswith("Not established")

    def test_a_relation_request_is_led_by_a_finding_that_states_the_link(self):
        a = syn.synthesize_answer(self.Q_LINK, [self.DIARY, self.FTP, self.SAME])
        assert a["verdict"] == "Lead finding"
        assert "identical" in a["lead"] and "photo1.jpg" in a["lead"]

    def test_a_conclusion_without_the_relation_does_not_answer_a_relation_request(self):
        concl = dict(self.DIARY, id="N1", kind="conclusion",
                     statement="The USB key and the captures belong to the same suspect's activity.")
        a = syn.synthesize_answer(self.Q_LINK, [concl, self.FTP])
        assert a["verdict"].startswith("Not established")

    def test_a_value_request_is_led_by_the_direct_finding_without_a_completeness_word(self):
        net = {"id": "C4", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "DC01",
               "statement": "Network: delivery IP is 203.0.113.44 (external, attacker host 'attacker-vm'); C2 IP is 10.0.0.90"}
        a = syn.synthesize_answer("Network — the delivery IP and the C2 IP.", [net])
        assert a["verdict"] == "Lead finding" and "203.0.113.44" in a["lead"]
        assert "Indicators found" not in a["text"] and "Answered" not in a["text"]
        other = {"id": "C5", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "DC01",
                 "statement": "A scheduled task named updater persisted the payload on the server."}
        b = syn.synthesize_answer("Network — the delivery IP and the C2 IP.", [other])
        assert b["verdict"].startswith("Not established")

    def test_a_yes_no_detection_question_keeps_its_verdicts(self):
        a = syn.synthesize_answer("Was the domain controller compromised?", [{
            "id": "C6", "kind": "claim", "status": "new", "confidence": "CONFIRMED", "host": "DC01",
            "statement": "DC01 was compromised through RDP brute force from 203.0.113.44."}])
        assert a["verdict"] == "Indicators found" and a["text"].startswith("Yes")


class TestAddsRelation:
    HEADS = ["photo1.jpg carved from the USB key", "photo1.jpg uploaded in the FTP session"]

    def test_a_relation_the_headlines_do_not_state_is_detected(self):
        assert syn._adds_relation("The two files are identical.", self.HEADS)
        assert syn._adds_relation("The carving proves the upload came from the key.", self.HEADS)
        assert syn._adds_relation("Daher stammt die Datei vom USB-Stick.", self.HEADS)

    def test_facts_stated_plainly_pass(self):
        assert not syn._adds_relation("photo1.jpg was carved from the USB key and uploaded in the FTP session.", self.HEADS)

    def test_a_relation_a_headline_states_may_be_repeated(self):
        heads = ["photo1.jpg on the key is identical to the uploaded photo1.jpg"]
        assert not syn._adds_relation("The two copies of photo1.jpg are identical.", heads)


class TestConclusionLead:
    GRAPH = {"nodes": {
        "C0001": {"id": "C0001", "kind": "claim", "status": "new", "confidence": "LIKELY",
                  "host": "CORP-WS02", "statement": "Plans.docx and the presentation were opened from the Documents folder."},
        "N0001": {"id": "N0001", "kind": "conclusion", "status": "new", "confidence": "LIKELY",
                  "host": "CORP-WS02",
                  "statement": ("The planning material comprises Plans.docx, the outline and the presentation. "
                                "They were edited over three days.")},
    }}

    def test_the_conclusions_first_sentence_is_the_lead(self):
        task = {"id": "task-0001", "text": "Intent — locate the planning material (outline, plan documents, presentation).",
                "status": "answered", "related_claim_ids": ["C0001", "N0001"]}
        ans = syn.answer_for_task(task, self.GRAPH, {})
        assert ans["conclusion_lead"] is True
        assert ans["lead"] == "The planning material comprises Plans.docx, the outline and the presentation."
        assert ans["text"].startswith(ans["lead"])


class TestShortenedPoints:
    """A point the answer had to shorten says so with an ellipsis; a
    fragment never ends in a full stop that makes it read as whole."""

    UPLOAD = ("FTP upload session in capture.pcap: 10.0.0.9 uploaded alpha1.jpg (41200 bytes), "
              "alpha3.jpg (88310 bytes), and bundle.zip (129875 bytes) to 10.0.0.40:21 using "
              "credentials USER jdoe / PASS example123 (2031-04-26 21:10-21:15 UTC)")

    def test_a_cut_point_ends_in_an_ellipsis(self):
        point = syn._plain_headline(self.UPLOAD)
        assert point.endswith("…") and not point.endswith("/…")

    def test_a_separator_left_by_a_cut_is_dropped(self):
        point = syn._plain_headline("Logged in with USER jdoe / (the password is in a later record")
        assert point == "Logged in with USER jdoe…"

    def test_a_point_that_fits_is_a_sentence(self):
        assert syn._plain_headline("Eraser was installed on HOST-A.") == "Eraser was installed on HOST-A"

    def test_the_answer_never_stacks_a_stop_on_a_cut(self):
        claim = {"id": "C0001", "confidence": "LIKELY", "status": "new", "statement": self.UPLOAD}
        short = {"id": "C0002", "confidence": "LIKELY", "status": "new",
                 "statement": "HTTP downloads of alpha4.jpg from 10.0.0.37 followed."}
        a = syn.synthesize_answer("Which file transfers appear in the network traces?", [claim, short])
        assert "…." not in a["text"] and "/." not in a["text"]
        assert a["lead"].endswith(("…", "."))


class TestAnswerPointsKeepTheFacts:
    """An answer point stands for what the finding says: a long "label:
    facts" lead keeps its facts (a finding's heading may still be the
    label), and a cut inside a parenthetical that only a label precedes
    keeps the parenthetical."""

    LABELLED = ("Categories of the copied material: layout drafts (slide decks), status "
                "reports (text documents), offers (text documents), and budget plans "
                "(spreadsheets). The four categories follow from the file names on the key.")
    PHASES = ("Phases: contact (an initial mail from third.party@example.com to "
              "jane.doe@example.com, recovered from the mailbox export of the workstation), "
              "planning (two replies from the subject), staging (copies to the key).")

    def test_a_labelled_lead_keeps_its_facts(self):
        point = syn._plain_headline(self.LABELLED)
        assert point.startswith("Categories of the copied material: layout drafts")
        assert point.endswith("…")

    def test_the_heading_of_the_same_finding_is_still_its_label(self):
        assert syn.headline(self.LABELLED) == "Categories of the copied material"

    def test_a_parenthetical_after_a_bare_label_is_kept(self):
        point = syn._plain_headline(self.PHASES)
        assert point.startswith("Contact (an initial mail from third.party@example.com")
        assert point.endswith("…)") and "…)…" not in point

    def test_a_parenthetical_after_a_statement_is_still_cut(self):
        point = syn._plain_headline("Logged in with USER jdoe / (the password is in a later record")
        assert point == "Logged in with USER jdoe…"

    def test_a_gap_listed_under_an_answer_names_what_went_unexamined(self):
        a = syn.synthesize_answer("Any exfiltration?", [GAP_CLAIM])
        assert any("(1) CORP-DC01 System and Application EVTX" in g for g in a["gaps"])


def _belief(i, statement, host="CORP-WS01", confidence="LIKELY"):
    return {"id": f"C{i:04d}", "statement": statement, "host": host,
            "confidence": confidence, "kind": "claim", "status": "new"}


_LATERAL = [
    _belief(1, "Lateral movement to other hosts by jane.doe: RDP from CORP-WS01 to CORP-DC01 at 10:02 UTC on 2031-03-04."),
    _belief(2, "Lateral movement to other hosts by jane.doe: SMB from CORP-WS01 to CORP-FS01 at 10:05 UTC on 2031-03-04."),
    _belief(3, "Lateral movement to other hosts by jane.doe: PsExec from CORP-WS01 to CORP-SQL01 at 10:09 UTC on 2031-03-04."),
]


class TestAnswerPointsFoldOnlyTheSameFact:
    """A point folds into a kept one only when it restates it; a series of
    facts under one label stays a series."""

    def test_three_destinations_under_one_label_stay_three(self):
        a = syn.synthesize_answer("Which hosts did the attacker move to laterally?", _LATERAL)
        assert len(a["points"]) == 3
        assert any("CORP-FS01" in p for p in a["points"])
        assert any("CORP-SQL01" in p for p in a["points"])

    def test_a_reworded_variant_on_the_same_host_folds_in_either_order(self):
        pair = [_belief(1, "Mimikatz was executed on CORP-WS01 from C:\\Temp\\m.exe at 10:02 UTC."),
                _belief(2, "Mimikatz was run on CORP-WS01 from C:\\Temp\\m.exe at 10:02 UTC, "
                           "dumping credentials from LSASS memory.")]
        for claims in (pair, pair[::-1]):
            assert len(syn.synthesize_answer("What ran on CORP-WS01?", claims)["points"]) == 1

    def test_the_same_text_on_two_hosts_names_each_host(self):
        text = "Credential dumping: mimikatz.exe was executed from C:\\Temp\\m.exe."
        a = syn.synthesize_answer("Which hosts ran mimikatz?",
                                  [_belief(1, text, "CORP-WS01"), _belief(2, text, "CORP-WS02")])
        assert len(a["points"]) == 2
        assert any(p.endswith("on CORP-WS01") for p in a["points"])
        assert any(p.endswith("on CORP-WS02") for p in a["points"])

    def test_the_yes_no_list_folds_a_variant(self):
        variant = _belief(4, _LATERAL[0]["statement"].rstrip(".") + ", using the account's cached password.")
        a = syn.synthesize_answer("Was there lateral movement?", _LATERAL + [variant])
        assert len(a["points"]) == 3

    def test_an_overview_tells_each_kind_of_event_once(self):
        logons = [_belief(i, f"Logon by jane.doe to CORP-WS01 at 0{i}:00 UTC on 2031-03-04.") for i in range(1, 6)]
        others = [_belief(8, "A scheduled task Updater was created on CORP-WS01 at 09:30 UTC on 2031-03-04."),
                  _belief(9, "Data was staged in C:\\Temp\\out.7z on CORP-WS01 at 09:45 UTC on 2031-03-04.")]
        a = syn.synthesize_answer("What happened on CORP-WS01?", logons + others,
                                  chronological=True, max_points=4)
        assert sum("Logon by jane.doe" in p for p in a["points"]) == 1
        assert any("Updater" in p for p in a["points"]) and any("out.7z" in p for p in a["points"])

    def test_switching_the_record_time_guard_off_does_not_change_answers(self, monkeypatch):
        monkeypatch.setenv("ATLAS_FINDING_NEAR_DUPLICATE_MIN", "off")
        pair = [_belief(1, "Mimikatz was executed on CORP-WS01 from C:\\Temp\\m.exe at 10:02 UTC."),
                _belief(2, "Mimikatz was run on CORP-WS01 from C:\\Temp\\m.exe at 10:02 UTC, "
                           "dumping credentials from LSASS memory.")]
        assert len(syn.synthesize_answer("What ran on CORP-WS01?", pair)["points"]) == 1


def test_record_number_twins_are_one_point():
    a = syn.synthesize_answer("Who logged on to CORP-DC01?", [
        _belief(1, "jane.doe logged on to CORP-DC01 (RecordNumber 1201) at 10:02 UTC on 2031-03-04."),
        _belief(2, "jane.doe logged on to CORP-DC01 (RecordNumber 1202) at 10:02 UTC on 2031-03-04.")])
    assert len(a["points"]) == 1


def test_a_series_alone_in_an_overview_is_not_folded():
    logons = [_belief(i, f"Logon by jane.doe to CORP-WS01 at 0{i}:00 UTC on 2031-03-04.") for i in range(1, 4)]
    a = syn.synthesize_answer("What happened on CORP-WS01?", logons, chronological=True, max_points=4)
    assert len(a["points"]) == 3


class TestTheOverviewLeadSaysWhereAndWhen:
    """An overview opens with when and where as far as they are known, in
    the answer's language, the preposition once."""

    EVENTS = [_belief(1, "A scheduled task Updater was created on CORP-WS01."),
              _belief(2, "Data was staged in C:\\Temp\\out.7z on CORP-WS01.")]

    @pytest.mark.parametrize("language, opening", [("en", "On CORP-WS01: "), ("de", "Auf CORP-WS01: ")])
    def test_without_a_time_span_the_host_leads(self, language, opening):
        a = syn.synthesize_answer("What happened on CORP-WS01?", self.EVENTS, chronological=True,
                                  max_points=4, language=language)
        assert a["text"].startswith(opening)

    def test_a_time_span_leads_and_the_host_follows(self):
        a = syn.synthesize_answer("What happened on CORP-WS01?",
                                  [_belief(1, "A scheduled task Updater was created at 2031-03-04 09:30:00 UTC.")],
                                  chronological=True, max_points=4)
        assert a["text"].startswith("2031-03-04 09:30:00 UTC on CORP-WS01: ")

    def test_twin_points_name_their_host_in_the_answers_language(self):
        twins = [_belief(1, "A scheduled task Updater was created.", host="CORP-WS01"),
                 _belief(2, "A scheduled task Updater was created.", host="CORP-WS02")]
        a = syn.synthesize_answer("What happened?", twins, chronological=True, max_points=4, language="de")
        assert a["text"].startswith("Auf CORP-WS01, CORP-WS02: ") and "created auf CORP-WS02" in a["text"]


class TestTheBeliefThatAnswersThisQuestionLeadsIt:
    """A word in most of the case's beliefs (the organisation's name, the
    domain in every account name) says nothing about which belief answers
    what; a conclusion leads the question it is about, not every question
    it shares a word with, and relevance comes before confidence."""

    QUESTIONS = (
        "How did the attacker keep persistence on the EXAMPLECORP hosts?",
        "Which EXAMPLECORP mail account sent the phishing mail?",
        "Was EXAMPLECORP data uploaded to cloud storage?",
        "Which network indicators did the attacker use against EXAMPLECORP?",
        "Was the EXAMPLECORP domain administrator password reset?",
    )

    @staticmethod
    def _graph():
        def node(nid, kind, statement, confidence="LIKELY"):
            return {"id": nid, "kind": kind, "status": "new", "statement": statement,
                    "confidence": confidence, "host": ""}
        nodes = [
            node("K1", "conclusion", "EXAMPLECORP persistence: the attacker installed a scheduled task "
                                     "Updater on CORP-WS01 running as examplecorp\\svc_backup.", "CONFIRMED"),
            node("K2", "conclusion", "EXAMPLECORP phishing: the mail account examplecorp\\jane.doe sent the "
                                     "phishing mail with the invoice attachment."),
            node("K3", "conclusion", "EXAMPLECORP upload: 4.2 GB were uploaded from CORP-FS01 to cloud "
                                     "storage at storage.example.com."),
            node("K4", "conclusion", "EXAMPLECORP network indicators: the attacker used 203.0.113.7 and "
                                     "c2.example.net."),
            node("C1", "claim", "EXAMPLECORP mail gateway logs cover the whole incident window."),
            node("C2", "claim", "The backup server CORP-BK01 shows no logon in the window."),
        ]
        return {"nodes": {n["id"]: n for n in nodes}}

    def test_each_question_is_led_by_its_own_conclusion(self):
        from core.answer_synthesis import answer_for_task
        graph = self._graph()
        for i, own in enumerate(("K1", "K2", "K3", "K4")):
            # the strong persistence conclusion is linked to every question
            # by word overlap, as record-time linking does
            task = {"id": f"t{i}", "text": self.QUESTIONS[i], "status": "answered",
                    "related_claim_ids": sorted({"K1", own})}
            ans = answer_for_task(task, graph, questions=list(self.QUESTIONS))
            first = graph["nodes"][own]["statement"].split(":")[0]
            assert ans["conclusion_lead"] and ans["lead"].startswith(first), (self.QUESTIONS[i], ans["lead"])

    def test_a_question_without_a_conclusion_of_its_own_is_not_led_by_one(self):
        from core.answer_synthesis import answer_for_task
        task = {"id": "t5", "text": self.QUESTIONS[4], "status": "open", "related_claim_ids": []}
        ans = answer_for_task(task, self._graph(), questions=list(self.QUESTIONS))
        assert not ans["conclusion_lead"]

    def test_relevance_survives_the_cut_before_confidence(self):
        from core.answer_synthesis import answer_for_task
        nodes = {f"S{i}": {"id": f"S{i}", "kind": "claim", "status": "new", "confidence": "CONFIRMED",
                           "statement": f"EXAMPLECORP share {i} was mapped on CORP-WS0{i % 9 + 1}.", "host": ""}
                 for i in range(10)}
        nodes["R"] = {"id": "R", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "",
                      "statement": "examplecorp\\jane.doe ran the encryptor locker.exe on CORP-WS03."}
        task = {"id": "t", "text": "Which EXAMPLECORP account ran the encryptor binary locker.exe?",
                "status": "open", "related_claim_ids": []}
        ans = answer_for_task(task, {"nodes": nodes})
        assert ans["supporting"] and ans["supporting"][0]["id"] == "R"
        assert "locker.exe" in ans["lead"]

    def test_weights_in_tiny_pools(self):
        from core.answer_synthesis import belief_weights
        one = {"statement": "alpha bravo", "host": ""}
        assert belief_weights([one]) is None
        two = belief_weights([one, {"statement": "alpha charlie", "host": ""}])
        assert two["alpha"] == 0.0 and two["bravo"] > 0 and two["charlie"] > 0
        three = belief_weights([one, {"statement": "alpha charlie", "host": ""},
                                {"statement": "delta charlie", "host": ""}])
        assert three["alpha"] == 0.0 and three["charlie"] == 0.0 and three["delta"] > 0

    def test_a_tie_between_two_questions_makes_the_conclusion_neither_ones(self):
        from core.answer_synthesis import answers_this_question
        stmt = "The attacker staged the archive on CORP-FS01."
        q1, q2 = "Is CORP-FS01 affected?", "Was CORP-FS01 encrypted?"
        assert not answers_this_question(q1, stmt, [q2]) and not answers_this_question(q2, stmt, [q1])
        assert answers_this_question(q1, stmt, [])

    def test_a_closed_question_takes_an_unlinked_conclusion_only_when_it_is_closer(self):
        from core.answer_synthesis import answer_for_task
        def node(nid, kind, statement):
            return {"id": nid, "kind": kind, "status": "new", "confidence": "LIKELY",
                    "statement": statement, "host": ""}
        q = "Which accounts were used on CORP-WS01?"
        graph = {"nodes": {
            "C1": node("C1", "claim", "Accounts jane.doe and svc_backup were used on CORP-WS01 for RDP."),
            "K1": node("K1", "conclusion", "CORP-WS01 was encrypted at 14:00 UTC."),
            "C2": node("C2", "claim", "Another logon was seen on CORP-FS01."),
        }}
        task = {"id": "t", "text": q, "status": "answered", "related_claim_ids": ["C1"]}
        # a conclusion that only names the question's host is no closer than the link
        ans = answer_for_task(task, graph, questions=[q, "When was CORP-WS01 encrypted?"])
        assert not ans["conclusion_lead"] and [n["id"] for n in ans["supporting"]] == ["C1"]
        graph["nodes"]["C1"]["statement"] = "A logon session to CORP-WS01 was observed."
        ans = answer_for_task(task, graph, questions=[q])
        assert not ans["conclusion_lead"], "as close as the link is not closer"
        graph["nodes"]["K2"] = node("K2", "conclusion",
                                    "The accounts jane.doe and svc_backup were used on CORP-WS01.")
        ans = answer_for_task(task, graph, questions=[q])
        assert ans["conclusion_lead"] and ans["lead"].startswith("The accounts jane.doe")
        assert {n["id"] for n in ans["supporting"]} == {"K2", "C1"}
        assert task["status"] == "answered" and task["related_claim_ids"] == ["C1"]

    def test_a_task_that_links_a_conclusion_of_its_own_takes_no_other(self):
        from core.answer_synthesis import answer_for_task
        def node(nid, kind, statement):
            return {"id": nid, "kind": kind, "status": "new", "confidence": "LIKELY",
                    "statement": statement, "host": ""}
        q = "Which accounts were used on CORP-WS01?"
        graph = {"nodes": {
            "K1": node("K1", "conclusion", "Only jane.doe logged on to CORP-WS01."),
            "K2": node("K2", "conclusion", "The accounts jane.doe and svc_backup were used on CORP-WS01."),
        }}
        task = {"id": "t", "text": q, "status": "partial", "related_claim_ids": ["K1"]}
        ans = answer_for_task(task, graph, questions=[q])
        assert [n["id"] for n in ans["supporting"]] == ["K1"] and ans["lead"].startswith("Only jane.doe")

    def test_an_unlinked_conclusion_leads_where_the_links_do_not_answer(self):
        from core.answer_synthesis import answer_for_task
        def node(nid, kind, statement):
            return {"id": nid, "kind": kind, "status": "new", "confidence": "LIKELY",
                    "statement": statement, "host": ""}
        q = "Which network indicators did the attacker use?"
        graph = {"nodes": {
            "C1": node("C1", "claim", "jane.doe logged on to CORP-WS02 interactively."),
            "K1": node("K1", "conclusion", "The attacker used the network indicators 203.0.113.7 and "
                                           "c2.example.net."),
        }}
        task = {"id": "t", "text": q, "status": "partial", "related_claim_ids": ["C1"]}
        ans = answer_for_task(task, graph, questions=[q])
        assert ans["has_answer"] and ans["conclusion_lead"] and "203.0.113.7" in ans["lead"]
        assert task["related_claim_ids"] == ["C1"] and task["status"] == "partial"

    def test_the_report_and_the_dashboard_give_the_same_answer(self):
        from core.answer_synthesis import answer_for_task, competing_questions
        from dashboard import read_models as rm
        graph = self._graph()
        tasks = [{"id": f"t{i}", "text": q, "status": "answered", "related_claim_ids": ["K1", f"K{i + 1}"]}
                 for i, q in enumerate(self.QUESTIONS[:4])]
        tasks.append({"id": "tx", "text": "Dropped question about the printer", "status": "dropped"})
        questions = competing_questions(tasks)
        assert "Dropped question about the printer" not in questions
        for t in tasks[:4]:
            report = answer_for_task(t, graph, {}, questions=questions)
            dash = rm.derive_task_answer(t, graph, questions)
            assert dash["summary"] == report["text"]

    def test_a_linked_conclusion_answers_a_yes_no_question_no_other_question_claims(self):
        from core.answer_synthesis import answer_for_task
        graph = {"nodes": {"K1": {"id": "K1", "kind": "conclusion", "status": "new", "confidence": "LIKELY",
                                  "host": "", "statement": "The attacker accessed CORP-FS01 over SMB."}}}
        task = {"id": "t", "text": "Did the attacker access the file server CORP-FS01?",
                "status": "answered", "related_claim_ids": ["K1"]}
        ans = answer_for_task(task, graph, questions=[task["text"], "Was data taken?"])
        assert ans["conclusion_lead"] and ans["lead"].startswith("The attacker accessed CORP-FS01")


_D1, _D2 = "2031-03-04", "2031-03-06"


def _dated(*statements):
    return [_belief(i, s) for i, s in enumerate(statements, 1)]


class TestTheSpanReadsTheTimeAStatementStates:
    """One time per belief, in the most precise form it states: a full
    timestamp, else a clock the sentence joins to a day, else a day
    standing alone; the first by position within a form."""

    @pytest.mark.parametrize("text, stamp", [
        (f"jane.doe logged on at 09:30 UTC on {_D1}.", f"{_D1} 09:30:00 UTC"),
        (f"A task ran at 9:30 on {_D1}", f"{_D1} 09:30:00"),
        (f"The session ended on {_D1} at 09:30:11 UTC.", f"{_D1} 09:30:11 UTC"),
        (f"jane.doe hat sich um 09:30 Uhr (UTC) am {_D1} angemeldet.", f"{_D1} 09:30:00 UTC"),
        (f"Die Sitzung endete am {_D1} um 7:05 Uhr.", f"{_D1} 07:05:00"),
        (f"The archive was written at 09:30Z on {_D1}.", f"{_D1} 09:30:00 UTC"),
        # a port or a hardware address before the clock is no clock
        (f"A session from 10.0.0.5:443 reached CORP-WS01:22 at 09:30 on {_D1}", f"{_D1} 09:30:00"),
        (f"The adapter 00:11:22:33:44:55 joined at 09:30 on {_D1}", f"{_D1} 09:30:00"),
        (f"The transfer began on {_D1} at 08:00 and ended at 09:30", f"{_D1} 08:00:00"),
    ])
    def test_a_clock_joined_to_a_day_is_read(self, text, stamp):
        assert syn._stated_time(text) == stamp

    @pytest.mark.parametrize("text", [
        f"The agent was installed on {_D1}.", f"Installed ({_D1}), then idle", f"Am {_D1}: Dienst angelegt"])
    def test_a_day_standing_alone_gives_the_day(self, text):
        assert syn._stated_time(text) == _D1

    @pytest.mark.parametrize("text", [
        f"The archive backup-{_D1}.zip was read", f"The log {_D1}.log was read",
        f"Files under logs/{_D1}/ were listed", f"Build {_D1}-1 ran", f"Update KB{_D1} is installed",
        "The value 2031-13-45 was seen", "d/d 1234-128-1:", "Nothing dated."])
    def test_a_day_inside_a_name_and_a_date_no_calendar_has_state_no_time(self, text):
        assert syn._stated_time(text) == ""

    @pytest.mark.parametrize("text", [
        f"jane.doe logged on at 9:30 PM on {_D1}",                    # a 12-hour clock is not read
        f"jane.doe logged on on {_D1} at 9:30 PM",
        f"The transfer ran 09:00-10:30 on {_D1}",                     # the end of a range
        f"The transfer ran 09:00–10:30 on {_D1}",
        f"The transfer ran between 08:00 and 09:30 UTC on {_D1}",
        f"The transfer ran from 08:00 to 09:30 on {_D1}",
        f"Die Übertragung lief von 08:00 bis 09:30 Uhr am {_D1}",
        f"jane.doe logged on at 25:99 on {_D1}",                      # no clock a day has
        f"jane.doe logged on at 08:00 and again at 17:00 on {_D1}",   # not the first clock the text states
        f"Anmeldungen um 09:00 und um 10:00 am {_D1}",
        f"Logons at 08:00, 09:00 and 17:00 on {_D1}",
        f"The service stopped at 08:00. It restarted at 09:15 on {_D1}.",
        f"Anmeldungen z. B. um 08:00 und ca. 10:00 am {_D1}",
        f"The service stopped at 08:00; on {_D1} at 09:15 it restarted",
        f"Der Dienst lief um 14:00 Uhr UTC+02:00 am {_D1}",           # a zone offset is no clock
        f"The task ran at 09:30 UTC+01:00 on {_D1}",
        f"The task ran at 09:30 +00:00 on {_D1}",
        f"The host clock was set to UTC+02:00 on {_D1}",
        f"The host clock was set to UTC-05:00 on {_D1}",
        f"The host clock was set to UTC\u221205:00 on {_D1}",
        f"A session reached CORP-WS01:22 on {_D1}",                    # a port after a host name
    ])
    def test_a_clock_that_binds_nothing_keeps_the_day_only(self, text):
        assert syn._stated_time(text) == _D1

    def test_a_range_gives_the_day_it_is_joined_to(self):
        assert syn._stated_time(f"The account was created on {_D1}; the transfer ran 09:00-10:30 on {_D2}.") == _D2

    def test_the_first_join_by_position_wins_across_both_shapes(self):
        text = f"On {_D1} at 09:30 a task was created; at 17:00 on {_D2} it was deleted."
        assert syn._stated_time(text) == f"{_D1} 09:30:00"

    def test_a_full_timestamp_is_read_as_the_record_validator_reads_it(self):
        from core.forensic_citation import normalize_timestamp
        after_a_day = f"Staged on {_D1}; the archive left at {_D2} 02:10:00."
        for text in (f"A task was created at {_D1} 09:30:00 UTC.", f"Seen {_D1}T09:30Z in the log", after_a_day):
            assert syn._stated_time(text) == normalize_timestamp(text) != ""
        assert syn._stated_time(after_a_day) == f"{_D2} 02:10:00"

    def test_each_end_of_the_span_prints_at_its_own_precision(self):
        assert syn._timespan(_dated(f"Installed on {_D1}.")) == _D1
        assert syn._timespan(_dated(f"Installed on {_D1}.", f"A task ran at {_D1} 09:30:00")) == _D1
        assert syn._timespan(_dated(f"A task ran at {_D1} 09:30:00", f"Removed on {_D2}.")) == f"{_D1} 09:30:00 → {_D2}"
        assert syn._timespan(_dated(f"Installed on {_D1}.", f"Ran at {_D2} 17:00:00", f"Ran at {_D2} 08:00")) \
            == f"{_D1} → {_D2} 17:00:00"
        assert syn._timespan(_dated(f"Ran at {_D1} 09:30:00", f"Ran at {_D2} 08:00", f"Removed on {_D2}")) \
            == f"{_D1} 09:30:00 → {_D2}"
        assert syn._timespan(_dated(f"Logon at 09:30 UTC on {_D1}.", f"Logoff at 17:05 UTC on {_D1}.")) \
            == f"{_D1} 09:30:00 UTC → {_D1} 17:05:00 UTC"
        assert syn._timespan(_dated("Nothing dated.")) == ""

    @pytest.mark.parametrize("language, on", [("en", "on"), ("de", "auf")])
    def test_an_overview_over_date_only_statements_opens_with_its_days(self, language, on):
        a = syn.synthesize_answer("What happened on CORP-WS01?", _dated(
            f"A scheduled task Updater was created on {_D1}.", f"Data was staged in C:\\Temp\\out.7z on {_D2}."),
            chronological=True, max_points=4, language=language)
        assert a["timespan"] == f"{_D1} → {_D2}"
        assert a["text"].startswith(f"{_D1} → {_D2} {on} CORP-WS01: ")


class TestTheGapWordsFollowTheAnswersLanguage:
    """What was not examined is said in the answer's language; the English
    words are part of the scaffold's fingerprint and stay as they are."""

    def test_the_english_gap_verdict_and_sentence_are_unchanged(self):
        a = syn.synthesize_answer("Any exfiltration?", [GAP_CLAIM])
        assert a["verdict"] == "Not established — required evidence was never examined"
        assert a["lead"] == a["verdict"] + "."
        assert a["text"] == (a["lead"] + " This answer is limited: 1 area(s) of evidence "
                             "were not examined (listed below) and could change it.")

    def test_a_german_answer_states_its_gap_in_german(self):
        a = syn.synthesize_answer("Wurden Daten abgezogen?", [GAP_CLAIM, STAGING_CLAIM], language="de")
        assert a["text"].endswith("Diese Antwort ist eingeschränkt: 1 Bereich(e) der Beweismittel wurden nicht "
                                  "untersucht (unten aufgeführt) und könnten die Antwort ändern.")
        assert "This answer is limited" not in a["text"]

    def test_a_gap_only_german_answer_is_german_and_stays_deterministic(self, tmp_path, monkeypatch):
        a = syn.synthesize_answer("Wurden Daten abgezogen?", [GAP_CLAIM], language="de")
        for key in ("verdict", "lead", "text"):
            assert a[key].startswith("Nicht geklärt — die erforderlichen Beweismittel wurden nie untersucht"), key
        assert "Not established" not in a["text"] and syn.answer_is_only_gaps(a)
        monkeypatch.setattr(providers, "resolve", lambda *args, **kw: pytest.fail("no provider is resolved"))
        assert syn.synthesize_answer_text(tmp_path, "t1", "Wurden Daten abgezogen?", a, "de") == a["text"]


def test_a_german_case_reads_the_reports_scaffold_on_the_dashboard(tmp_path):
    """The dashboard builds the scaffold in the report's language: the same
    words give the same fingerprint, so the card finds the text the report
    cached and says what the report says."""
    from core.case_config import set_report_language
    from dashboard import read_models as rm

    case = tmp_path / "case"
    case.mkdir()
    set_report_language(case, "de")
    q = "Hat sich jane.doe an CORP-WS01 angemeldet?"
    graph = {"_case_dir": str(case), "nodes": {
        "C0001": {"id": "C0001", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "CORP-WS01",
                  "statement": f"jane.doe hat sich am {_D1} um 09:30 Uhr an CORP-WS01 angemeldet (Logon Typ 10)."},
        "C0002": {"id": "C0002", "kind": "claim", "status": "new", "confidence": "LIKELY", "host": "CORP-WS01",
                  "statement": f"Die Sitzung von jane.doe auf CORP-WS01 endete am {_D1}."},
        "C0006": dict(GAP_CLAIM, kind="claim"),
    }}
    task = {"id": "t1", "text": q, "status": "answered", "related_claim_ids": ["C0001", "C0002"]}
    report = syn.answer_for_task(task, graph, {}, language="de", questions=[q])
    assert report["text"].startswith("Ja — ")
    assert report["text"] != syn.answer_for_task(task, graph, {}, questions=[q])["text"]
    assert rm.derive_task_answer(task, graph, [q])["summary"] == report["text"]
    written = report["lead"] + " Die Sitzung endete am selben Tag."
    syn._save_cache(str(case), {"t1": {"text": written, "fingerprint": syn.scaffold_fingerprint(report)}})
    assert rm.derive_task_answer(task, graph, [q])["summary"] == written
    unread = {"id": "t2", "text": "Wurden Daten abgezogen?", "status": "partial", "related_claim_ids": ["C0006"]}
    assert rm.derive_task_answer(unread, graph, [q, unread["text"]])["verdict"].startswith("Nicht geklärt")


def test_the_answer_reads_the_part_bindings_before_the_task_links():
    """A close that bound a part to the answering belief while the task's
    links point at a belief about the excluded thing must still answer with
    the bound belief: a question that excludes a thing shares its words
    with the belief that names it."""
    from core.answer_synthesis import answer_for_task

    graph = {"nodes": {
        "C0001": {"id": "C0001", "kind": "claim", "status": "new", "confidence": "LIKELY",
                  "statement": "The nightly backup job on CORP-WS02 ran as scheduled at 02:00 UTC every day.",
                  "host": "CORP-WS02"},
        "C0002": {"id": "C0002", "kind": "claim", "status": "new", "confidence": "LIKELY",
                  "statement": "The job SyncHelperUpdate on CORP-WS05 launched dropper.exe on 2031-02-04 10:00 UTC.",
                  "host": "CORP-WS05"},
    }}
    task = {"id": "task-0001", "status": "answered",
            "text": "Which scheduled job other than the nightly backup launched the dropper?",
            "related_claim_ids": ["C0001"],
            "parts": [{"id": "p1", "text": "which scheduled job other than the nightly backup launched the dropper",
                       "type": "list", "kind": "value", "status": "answered", "claim_ids": ["C0002"],
                       "closed_by": "analyst"}]}
    out = answer_for_task(task, graph)
    assert out["has_answer"]
    assert out["supporting"][0]["id"] == "C0002"
    assert out["text"].lower().startswith("job synchelperupdate on corp-ws05")


def test_the_persistence_vocabulary_needs_the_word_service():
    """``service`` counts as a whole word or as the ServiceDll value, never
    inside another name; ``dienst`` never inside the weekday."""
    from core.answer_synthesis import speaks_to

    question = "What persistence mechanism did the implant set up?"
    assert not speaks_to(question, "SyncServiceHost.exe was copied to C:\\ProgramData\\SyncHelper\\ on CORP-WS03.")
    assert not speaks_to(question, "Am Dienstag wurde die Datei nach CORP-WS03 kopiert.")
    assert speaks_to(question, "A service named SyncHelper was created on CORP-WS03 to start SyncServiceHost.exe at boot.")
    assert speaks_to(question, "The ServiceDll value of the netsvcs group on CORP-WS03 points at a dropped DLL.")
    assert speaks_to(question, "Der Dienst SyncHelper wurde auf CORP-WS03 angelegt.")


class TestAYesNoAnswerWritesItsVerdictOnce:
    """A headline that opens with the renderer's verdict is the lead as
    written. One that opens with the opposite word, a determiner or a
    quotation keeps the renderer's word, and the weak lead keeps its
    prefix."""

    Q = "Was data exfiltrated from CORP-WS01?"
    Q_DE = "Wurden Daten von CORP-WS01 exfiltriert?"
    FACT = "data was exfiltrated from CORP-WS01 to 203.0.113.7 over FTP."

    @staticmethod
    def _lead(question, statement, language="en"):
        nodes = [_belief(1, statement, confidence="CONFIRMED")]
        return syn.synthesize_answer(question, nodes, language=language)["lead"]

    @pytest.mark.parametrize("sep", [", ", " - ", " \u2014 ", ": "])
    def test_a_headline_that_opens_with_yes_is_the_lead_as_written(self, sep):
        statement = "Yes" + sep + self.FACT
        lead = self._lead(self.Q, statement)
        assert lead == statement
        assert lead.count("Yes") == 1

    @pytest.mark.parametrize("statement", [
        "Ja, Daten wurden von CORP-WS01 per FTP an 203.0.113.7 exfiltriert.",
        "Yes, data was exfiltrated from CORP-WS01 to 203.0.113.7 over FTP.",
    ])
    def test_a_german_report_reads_the_verdict_in_either_language(self, statement):
        lead = self._lead(self.Q_DE, statement, "de")
        assert lead == statement
        assert "Ja \u2014" not in lead

    @pytest.mark.parametrize("question, statement, language", [
        (Q, "No, no exfiltration from CORP-WS01 was found in the proxy logs.", "en"),
        (Q, "No. Exfiltration from CORP-WS01 was not found in the proxy logs.", "en"),
        (Q_DE, "Nein, es wurde keine Exfiltration von CORP-WS01 gefunden.", "de"),
    ])
    def test_an_absence_headline_that_opens_with_no_is_the_lead_as_written(self, question, statement, language):
        assert self._lead(question, statement, language) == statement

    def test_a_determiner_is_no_verdict(self):
        assert self._lead(self.Q, "No exfiltration from CORP-WS01 was found in the proxy logs.") == (
            "No \u2014 no supporting evidence was found; No exfiltration from CORP-WS01 was found in the proxy logs.")

    def test_an_opposite_word_stays_beside_the_renderers(self):
        """The renderer cannot judge which word holds, so it drops neither."""
        assert self._lead(
            self.Q, "No, data was exfiltrated from CORP-WS02, and CORP-WS01 only staged it for exfiltration.") == (
            "Yes \u2014 No, data was exfiltrated from CORP-WS02, and CORP-WS01 only staged it for exfiltration.")
        assert self._lead(
            self.Q, "Yes, the logs are complete: no evidence of exfiltration from CORP-WS01 was found.") == (
            "No \u2014 no supporting evidence was found; Yes, the logs are complete: no evidence of "
            "exfiltration from CORP-WS01 was found.")

    def test_the_weak_lead_keeps_its_prefix_and_the_headline(self):
        assert self._lead(self.Q, "Yes, the archive tool 7z.exe was started on CORP-WS01 by jane.doe.") == (
            "Indications only \u2014 Yes, the archive tool 7z.exe was started on CORP-WS01 by jane.doe.")

    def test_a_quoted_verdict_is_reported_text(self):
        statement = '"Yes, exfiltrate it" was typed by jane.doe before data was exfiltrated from CORP-WS01.'
        assert self._lead(self.Q, statement) == "Yes \u2014 " + statement

    @pytest.mark.parametrize("kind, status, linked, rivals", [
        ("claim", "answered", ["C0001"], []),       # a closed task with a linked claim
        ("claim", "open", [], []),                  # an open task answered by relevance
        ("conclusion", "answered", ["C0001"],       # a conclusion a rival question owns
         ["Which data was exfiltrated from CORP-WS01 over FTP to 203.0.113.7?"]),
    ])
    def test_the_task_answer_opens_with_one_verdict(self, kind, status, linked, rivals):
        node = dict(_belief(1, "Yes, " + self.FACT, confidence="CONFIRMED"), kind=kind)
        task = {"id": "task-0001", "text": self.Q, "status": status, "related_claim_ids": linked}
        ans = syn.answer_for_task(task, {"nodes": {node["id"]: node}}, questions=[self.Q] + rivals)
        assert not ans["conclusion_lead"]
        assert ans["text"] == "Yes, " + self.FACT

    def test_the_support_points_hold_only_the_second_finding(self):
        nodes = [_belief(1, "Yes, " + self.FACT, confidence="CONFIRMED"),
                 _belief(2, "The archive plans.zip was uploaded to 203.0.113.7 at 2031-03-04 10:00 UTC by jane.doe.",
                         confidence="CONFIRMED")]
        task = {"id": "task-0001", "text": self.Q, "status": "answered", "related_claim_ids": ["C0001", "C0002"]}
        ans = syn.answer_for_task(task, {"nodes": {n["id"]: n for n in nodes}}, questions=[self.Q])
        assert ans["lead"] == "Yes, " + self.FACT
        assert syn._support_points(ans) == [
            "Archive plans.zip was uploaded to 203.0.113.7 at 2031-03-04 10:00 UTC by jane.doe"]

    @pytest.mark.parametrize("sep", [", ", ",", " - ", "- ", " \u2014 ", "\u2014", " \u2013 ", ": ", "; ", ". ", "! "])
    def test_own_verdict_reads_every_verdict_word_with_every_separator(self, sep):
        for yes, no in syn._YES_NO_WORDS.values():
            for word, side in ((yes, "yes"), (no, "no")):
                for form in (word, word.lower(), word.upper()):
                    assert syn.own_verdict(form + sep + "x") == side, (form, sep)

    @pytest.mark.parametrize("lead", [
        "No evidence of exfiltration was found.", "Nobody, it seems, logged on to CORP-WS01.",
        "Yesterday, data left CORP-WS01.", "Not found.", "Jan. 2031 logs are missing.",
        "Yes-man is a local account on CORP-WS01.", "Data was exfiltrated.", "",
    ])
    def test_own_verdict_reads_no_other_opener(self, lead):
        assert syn.own_verdict(lead) == ""


class TestADescribedActAloneNeverEarnsTheYes:
    """A question that names an act only inside a definite description ("the
    deleted file", "the SMB beacon") presupposes that act; what it asks is
    the rest of the sentence. A finding whose lead shares only the described
    act is an indication. The Yes needs a lead that is direct for the
    question as written and for what it asks without its described things.
    What is asked is shared by its content words and acts: no function word
    of either report language tells (an auxiliary both sentences use).
    Order, leads and record-time links keep reading the whole question."""

    WEAK = "Possible indicators, weakly supported"
    FOUND = "Indicators found"
    ENC = ("Files under D:\\Finance on CORP-FS01 were encrypted and renamed to .locked.", "CORP-FS01")
    BACKED_UP = ("The encrypted share \\\\CORP-FS01\\finance was backed up to CORP-BK01 on 2031-03-01.", "CORP-FS01")
    UPLOAD = ("staging.7z (12 GB) was uploaded to 203.0.113.9 from CORP-FS01 at 2031-03-04 02:00 UTC.", "CORP-FS01")
    PHISH = ("The attacker compromised CORP-WS01 through a phishing attachment.", "CORP-WS01")
    RDP_LOGON = ("An RDP logon from 203.0.113.5 to CORP-DC01 succeeded at 2031-03-03 22:10 UTC.", "CORP-DC01")
    WEVTUTIL = ("wevtutil.exe cl Security was run on CORP-DC01 at 2031-03-04 03:00 UTC.", "CORP-DC01")
    # Other beliefs of the same case, so the case weights apply: a host most
    # of them name tells nothing apart.
    OTHERS = ("The account svc-backup holds a service principal name on CORP-DC01.",
              "Kerberos tickets for svc-backup were requested from CORP-DC01.",
              "The time service on CORP-DC01 was resynchronised.",
              "Group policy was refreshed on CORP-DC01.")
    # The same in German (case_weights="de"): there an auxiliary is in most
    # beliefs and weighs nothing, among the English ones it is a rare word.
    OTHERS_DE = ("Das Konto svc-backup hat einen Dienstprinzipalnamen auf CORP-DC01.",
                 "Kerberos-Tickets f\u00fcr svc-backup wurden von CORP-DC01 angefordert.",
                 "Der Zeitdienst auf CORP-DC01 wurde neu synchronisiert.",
                 "Die Gruppenrichtlinie auf CORP-DC01 wurde aktualisiert.")
    PHISH_DE = ("CORP-WS01 wurde \u00fcber einen Phishing-Anhang kompromittiert.", "CORP-WS01")

    @classmethod
    def _answer(cls, question, *findings, language="en", case_weights=False):
        nodes = [_belief(i, s, host=h, confidence="CONFIRMED") for i, (s, h) in enumerate(findings, 1)]
        weights = None
        if case_weights:
            others = cls.OTHERS_DE if case_weights == "de" else cls.OTHERS
            weights = syn.belief_weights(
                nodes + [_belief(50 + i, s, host="CORP-DC01") for i, s in enumerate(others)])
        return syn.synthesize_answer(question, nodes, language=language, weights=weights)

    @pytest.mark.parametrize("question, finding", [
        ("Did the SMB beacon reach the domain controller?", ("SMB signing is disabled on CORP-WS01.", "CORP-WS01")),
        ("Was the compromised account used on the file server?", PHISH),
        ("Was the encrypted share backed up?", ENC),
        ("Was the deleted file recovered?", ("The archive staging.7z was wiped from CORP-FS01 with sdelete.", "CORP-FS01")),
        # two describing words in a row
        ("Was the compromised RDP session closed?", RDP_LOGON),
        # the described thing as a label before the request
        ("The deleted files \u2014 were they recovered?",
         ("The file budget.xlsx was deleted from CORP-FS01 at 2031-03-04 11:00 UTC.", "CORP-FS01")),
        # the describing act and the head noun, nothing of what is asked
        ("Was the compromised account used on the file server?",
         ("The attacker breached the account svc-backup by Kerberoasting.", "CORP-DC01")),
        ("Was the installed service signed?", ("A service named UpdSvc was installed on CORP-WS01 by jane.doe.", "CORP-WS01")),
    ])
    @pytest.mark.parametrize("case_weights", [False, True])
    def test_a_lead_that_shares_only_the_described_act_is_an_indication(self, question, finding, case_weights):
        a = self._answer(question, finding, case_weights=case_weights)
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Indications only") and "Yes" not in a["lead"]

    @pytest.mark.parametrize("question, finding", [
        # a participle, a hyphen compound with a name, a contraction
        ("Wurde die verschl\u00fcsselte Freigabe gesichert?", ("Die Dateien auf CORP-FS01 wurden verschl\u00fcsselt.", "CORP-FS01")),
        ("Hat der SMB-Beacon den Dom\u00e4nencontroller erreicht?",
         ("Der SMB-Dienst auf CORP-WS01 erlaubt unsignierte Sitzungen.", "CORP-WS01")),
        ("Wurde vom kompromittierten Konto aus auf CORP-FS01 zugegriffen?",
         ("Das Konto svc-backup ist kompromittiert.", "CORP-DC01")),
    ])
    def test_a_german_described_act_is_an_indication(self, question, finding):
        a = self._answer(question, finding, language="de")
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Nur Hinweise") and not a["lead"].startswith("Ja")

    @pytest.mark.parametrize("question, finding", [
        ("Did the SMB beacon reach the domain controller?",
         ("The beacon on CORP-WS02 polled 203.0.113.7 every 60 seconds.", "CORP-WS02")),
        ("Was the compromised account used on the file server?",
         ("The account svc-backup has a password that never expires.", "CORP-DC01")),
        ("Was the encrypted share backed up?", ("The share \\\\CORP-FS01\\finance holds 40 GB of spreadsheets.", "CORP-FS01")),
    ])
    def test_a_lead_that_shares_only_the_head_noun_stays_an_indication(self, question, finding):
        a = self._answer(question, finding)
        assert a["verdict"] == self.WEAK and a["lead"].startswith("Indications only")

    def test_a_described_act_alone_never_earns_the_yes_even_from_a_finding_about_the_same_event(self):
        """The upload is the event the question describes the data by, and
        its lead says nothing of what is asked in the question's words: it
        leads the answer as an indication. Lexically it is the same as a
        finding about another event that shares the described act, and the
        answer does not tell the two apart by guessing."""
        a = self._answer("Did the stolen data leave the network?", self.UPLOAD)
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Indications only") and "Staging.7z (12 GB) was uploaded to 203.0.113.9" in a["lead"]

    @pytest.mark.parametrize("question, finding, language", [
        # the lead restates the described thing and a word of what is asked
        ("Was the encrypted share backed up?", BACKED_UP, "en"),
        ("Was the deleted file recovered?",
         ("The deleted file budget.xlsx was recovered from the recycle bin of jane.doe.", "CORP-FS01"), "en"),
        ("Did the SMB beacon reach the domain controller?",
         ("The SMB beacon reached the domain controller CORP-DC01 at 2031-03-04 01:00 UTC.", "CORP-DC01"), "en"),
        ("Wurde die verschl\u00fcsselte Freigabe gesichert?",
         ("Die verschl\u00fcsselte Freigabe wurde am 2031-03-01 auf CORP-BK01 gesichert.", "CORP-FS01"), "de"),
        # the described thing is what a named subject is said to be
        ("Was CORP-WS01 the compromised host?", PHISH, "en"),
        # what is asked names its own act, and the lead states it
        ("Was the encrypted archive deleted from CORP-FS01?",
         ("The encrypted archive staging.7z was wiped from CORP-FS01 with sdelete.", "CORP-FS01"), "en"),
    ])
    def test_a_lead_that_states_what_is_asked_keeps_the_yes(self, question, finding, language):
        a = self._answer(question, finding, language=language)
        assert a["verdict"] == self.FOUND
        assert a["lead"].startswith("Ja" if language == "de" else "Yes")

    @pytest.mark.parametrize("question, finding", [
        # the same act on another host than the one asked about
        ("Was CORP-WS01 the compromised host?", ("The attacker compromised CORP-WS02 through a phishing attachment.", "CORP-WS02")),
        # what is asked names its own act; the lead shares a word of it, not the act
        ("Was the encrypted archive deleted from CORP-FS01?",
         ("The encrypted archive staging.7z was found on CORP-FS01 in C:\\Temp.", "CORP-FS01")),
    ])
    def test_a_lead_that_misses_what_is_asked_is_an_indication(self, question, finding):
        a = self._answer(question, finding)
        assert a["verdict"] == self.WEAK and a["lead"].startswith("Indications only")

    def test_the_yes_is_led_by_the_finding_that_states_what_is_asked(self):
        """The stronger finding shares only the described act: it neither
        leads the Yes nor stands among its points."""
        nodes = [_belief(1, self.ENC[0], host="CORP-FS01", confidence="CONFIRMED"),
                 _belief(2, self.BACKED_UP[0], host="CORP-FS01", confidence="LIKELY")]
        a = syn.synthesize_answer("Was the encrypted share backed up?", nodes)
        assert a["lead"].startswith("Yes") and "was backed up to CORP-BK01" in a["lead"]
        assert len(a["points"]) == 1 and "renamed to .locked" not in " ".join(a["points"])

    @pytest.mark.parametrize("question, finding", [
        ("Was the SMB share encrypted?", ENC),
        ("Was the stolen data uploaded to a cloud service?", UPLOAD),
    ])
    def test_an_act_asked_about_a_described_thing_keeps_the_yes(self, question, finding):
        assert syn._asked(question)[0] != question
        a = self._answer(question, finding)
        assert a["verdict"] == self.FOUND and a["lead"].startswith("Yes")

    @pytest.mark.parametrize("question, finding, language", [
        ("Was the stolen data uploaded to 203.0.113.9?", ("Customer records were stolen from CORP-FS01.", "CORP-FS01"), "en"),
        ("Wurden die gestohlenen Daten hochgeladen?", ("Kundendaten wurden von CORP-FS01 gestohlen.", "CORP-FS01"), "de"),
        # the describing act on another host than the one asked about
        ("Was the downloaded payload staged on CORP-FS01?", ("u.exe was downloaded from 203.0.113.7 to CORP-WS01.", "CORP-WS01"), "en"),
        # the label names an act of the describing word's kind
        ("Ransomware \u2014 were the encrypted files recoverable?", ENC, "en"),
    ])
    @pytest.mark.parametrize("case_weights", [False, True])
    def test_a_lead_that_repeats_the_describing_word_states_no_asked_act_of_its_kind(
            self, question, finding, language, case_weights):
        """What is asked names an act of the same kind as the describing
        word (stolen and uploaded, downloaded and staged). The lead's only
        word of that kind is the describing word itself: it repeats the
        description and leads as an indication."""
        a = self._answer(question, finding, language=language, case_weights=case_weights)
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Nur Hinweise" if language == "de" else "Indications only")
        assert finding[0][3:40] in a["lead"]

    @pytest.mark.parametrize("question, finding, language", [
        # the lead names the asked act in a word of its own
        ("Was the stolen data uploaded to 203.0.113.9?", UPLOAD, "en"),
        ("Wurden die gestohlenen Daten hochgeladen?", ("Die Daten wurden auf 203.0.113.9 hochgeladen.", "CORP-FS01"), "de"),
        # a describing name is the asked act's own word and counts
        ("Did the attacker clear the Security log with the wevtutil utility?", WEVTUTIL, "en"),
        ("Did the attacker use the compromised RDP session to move laterally?", RDP_LOGON, "en"),
    ])
    def test_a_lead_with_its_own_word_for_the_asked_act_keeps_the_yes(self, question, finding, language):
        assert syn._asked(question)[0] != question
        a = self._answer(question, finding, language=language)
        assert a["verdict"] == self.FOUND
        assert a["lead"].startswith("Ja" if language == "de" else "Yes")

    @pytest.mark.parametrize("question, finding, language", [
        # the lead uses the question's own auxiliary, singular as the question
        ("Wurde der kompromittierte Host isoliert?", PHISH_DE, "de"),
        ("Wurde das gel\u00f6schte Konto wiederhergestellt?",
         ("Das Konto svc-backup wurde auf CORP-DC01 gel\u00f6scht.", "CORP-DC01"), "de"),
        ("Wurde die verschl\u00fcsselte Freigabe gesichert?", ("Die Freigabe auf CORP-FS01 wurde verschl\u00fcsselt.", "CORP-FS01"), "de"),
        ("Ist der kompromittierte Host noch im Netz?",
         ("CORP-WS01 ist \u00fcber einen Phishing-Anhang kompromittiert worden.", "CORP-WS01"), "de"),
        # the auxiliary, and the auxiliary and a preposition
        ("Wurde vom kompromittierten Konto aus auf CORP-FS01 zugegriffen?",
         ("Das Konto svc-backup wurde kompromittiert.", "CORP-DC01"), "de"),
        ("Wurde vom kompromittierten Konto aus auf CORP-FS01 zugegriffen?",
         ("Das Konto svc-backup wurde auf CORP-DC01 kompromittiert.", "CORP-DC01"), "de"),
        # an adverb
        ("Was the compromised host still online?", ("CORP-WS01 was compromised and is still beaconing.", "CORP-WS01"), "en"),
    ])
    @pytest.mark.parametrize("case_weights", [False, "en", "de"])
    def test_a_function_word_shared_with_what_is_asked_tells_nothing(self, question, finding, language, case_weights):
        """The lead shares the described act and, with what is asked, only
        function words. Whether the two sentences use the same auxiliary,
        preposition or adverb decides nothing, with and without the case
        weights."""
        a = self._answer(question, finding, language=language, case_weights=case_weights)
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Nur Hinweise" if language == "de" else "Indications only")
        assert finding[0][4:38] in a["lead"]

    @pytest.mark.parametrize("question, finding, language", [
        # what is asked in plain words, the described thing restated
        ("Wurde der kompromittierte Host isoliert?",
         ("Der kompromittierte Host CORP-WS01 wurde am 2031-03-05 vom Netz isoliert.", "CORP-WS01"), "de"),
        ("Ist der kompromittierte Host noch im Netz?",
         ("Der kompromittierte Host CORP-WS01 ist weiterhin im Netz erreichbar.", "CORP-WS01"), "de"),
        ("Wurde vom kompromittierten Konto aus auf CORP-FS01 zugegriffen?",
         ("Vom kompromittierten Konto svc-backup wurde auf CORP-FS01 zugegriffen.", "CORP-FS01"), "de"),
        ("Was the compromised host still online?",
         ("The compromised host CORP-WS01 was still online at 2031-03-06 08:00 UTC.", "CORP-WS01"), "en"),
        # what is asked names its own act, and the lead states it
        ("Wurde das kompromittierte Konto gel\u00f6scht?",
         ("Das Konto svc-backup wurde am 2031-03-05 auf CORP-DC01 gel\u00f6scht.", "CORP-DC01"), "de"),
    ])
    @pytest.mark.parametrize("case_weights", [False, "en", "de"])
    def test_a_content_word_or_an_act_of_what_is_asked_keeps_the_yes(self, question, finding, language, case_weights):
        assert syn._asked(question)[0] != question
        a = self._answer(question, finding, language=language, case_weights=case_weights)
        assert a["verdict"] == self.FOUND
        assert a["lead"].startswith("Ja" if language == "de" else "Yes")

    @pytest.mark.parametrize("finding", [
        PHISH_DE, ("CORP-WS01 ist \u00fcber einen Phishing-Anhang kompromittiert worden.", "CORP-WS01")])
    @pytest.mark.parametrize("case_weights", [False, "en", "de"])
    def test_a_german_question_that_keeps_only_its_frame_is_read_whole(self, finding, case_weights):
        """Beside the phrase only an auxiliary and a pronoun are left: the
        phrase is what is asked, whatever auxiliary the lead uses."""
        question = "Ist das der kompromittierte Host?"
        assert syn._asked(question)[0] == question
        a = self._answer(question, finding, language="de", case_weights=case_weights)
        assert a["verdict"] == self.FOUND and a["lead"].startswith("Ja")

    @pytest.mark.parametrize("question, finding, language", [
        ("Is the deleted file still there?",
         ("The file budget.xlsx was deleted from CORP-FS01 at 2031-03-04 11:00 UTC.", "CORP-FS01"), "en"),
        ("Is the compromised host back up?", PHISH, "en"),
        ("Ist der kompromittierte Host noch da?", PHISH_DE, "de"),
        # the price: the lead repeats the function words, and they tell nothing
        ("Is the compromised host back up?", ("The compromised host CORP-WS01 is back up since 2031-03-06.", "CORP-WS01"), "en"),
    ])
    def test_what_is_asked_in_function_words_alone_is_shared_by_no_lead(self, question, finding, language):
        """An adverb or a preposition left beside the phrase is something
        asked, so the question is not read whole; no lead shares it."""
        assert syn._asked(question)[0] != question
        a = self._answer(question, finding, language=language)
        assert a["verdict"] == self.WEAK
        assert a["lead"].startswith("Nur Hinweise" if language == "de" else "Indications only")

    def test_the_function_words_of_both_languages_are_read_as_the_tokenizer_splits_them(self):
        frame, function = syn._function_tokens(frame_only=True), syn._function_tokens()
        assert frame < function
        assert {"wurde", "ist", "das", "nicht", "could", "these"} <= frame
        # "ber": "\u00fcber" as link_tokens cuts it
        assert {"still", "back", "noch", "auf", "aus", "ber"} <= function - frame
        assert not {"online", "netz", "isoliert", "zugegriffen", "backed", "recovered"} & function
        assert syn._relevance("Wurde isoliert?", "CORP-WS01 wurde kompromittiert.") == 1
        assert syn._relevance("Wurde isoliert?", "CORP-WS01 wurde kompromittiert.", skip=function) == 0
        assert syn._relevance("Wurde isoliert?", "CORP-WS01 wurde isoliert.", skip=function) == 1

    def test_a_question_that_asks_nothing_beside_its_described_thing_is_read_whole(self):
        """Without the phrase only the frame of a question is left (no other
        word, no act), so the phrase is what is asked. An act alone is
        something left."""
        assert syn._asked("Could this be the compromised host?")[0] == "Could this be the compromised host?"
        assert syn._asked("Is this the compromised host?")[0] == "Is this the compromised host?"
        assert self._answer("Is this the compromised host?", self.PHISH)["lead"].startswith("Yes")
        assert syn._asked("Did the compromised account log in?")[0].split() == ["Did", "log", "in?"]
        a = self._answer("Did the compromised account log in?",
                         ("The attacker breached the account svc-backup by Kerberoasting.", "CORP-DC01"))
        assert a["verdict"] == self.WEAK and a["lead"].startswith("Indications only")

    @pytest.mark.parametrize("question, finding, language, case_weights", [
        # the asked act is a participle after a plain noun phrase
        ("Wurde die Freigabe verschl\u00fcsselt?", ("Die Dateien auf CORP-FS01 wurden verschl\u00fcsselt.", "CORP-FS01"), "de", False),
        # an act named by two words
        ("Was the scheduled task created by the attacker?",
         ("A scheduled task Updater was created on CORP-WS01 by jane.doe.", "CORP-WS01"), "en", False),
        # a name without the definite article
        ("Was RDP used to reach CORP-DC01?", RDP_LOGON, "en", False),
        ("Did an RDP session reach CORP-DC01?", RDP_LOGON, "en", False),
        # a name that is itself what the question asks about
        ("Was the wevtutil executed?", ("wevtutil.exe was executed on CORP-DC01 at 2031-03-04 03:00 UTC.", "CORP-DC01"), "en", False),
        ("Was the 1102 logged?", ("Event 1102 was logged on CORP-DC01 at 2031-03-04 03:00 UTC.", "CORP-DC01"), "en", False),
        ("Was the RDP enabled on CORP-DC01?",
         ("RDP was enabled on CORP-DC01 through the fDenyTSConnections value.", "CORP-DC01"), "en", True),
        ("Wurde das RDP aktiviert?", ("RDP wurde auf CORP-DC01 aktiviert.", "CORP-DC01"), "de", False),
        # after a name: a function word, an irregular participle, an -ly word
        ("Was the RDP to CORP-DC01 successful?", RDP_LOGON, "en", True),
        ("Was the RDP ever used?", RDP_LOGON, "en", True),
        ("Was the wevtutil run on CORP-DC01?", WEVTUTIL, "en", True),
        ("Was the 1102 seen on CORP-DC01?", ("Event 1102 was logged on CORP-DC01 at 2031-03-04 03:00 UTC.", "CORP-DC01"), "en", True),
        ("Was the RDP remotely reachable?", ("RDP on CORP-DC01 accepted connections from 203.0.113.5.", "CORP-DC01"), "en", True),
        # nothing is asked beside the name: the question is read whole
        ("Did the RDP fail?", ("An RDP logon from 203.0.113.5 to CORP-DC01 failed at 2031-03-03 22:05 UTC.", "CORP-DC01"), "en", True),
    ])
    def test_an_act_the_question_asks_about_keeps_the_yes(self, question, finding, language, case_weights):
        assert syn._asked(question)[0] == question
        a = self._answer(question, finding, language=language, case_weights=case_weights)
        assert a["verdict"] == self.FOUND
        assert a["lead"].startswith("Ja" if language == "de" else "Yes")

    def test_the_analysts_own_conclusion_keeps_the_yes(self):
        """A conclusion is judged against the whole question; the same
        sentence as a finding shares only the described act."""
        statement = "A first full backup of the encrypted share ran on 2031-03-05."
        for kind, opener in (("conclusion", "Yes"), ("claim", "Indications only")):
            node = dict(_belief(1, statement, host="CORP-FS01"), kind=kind)
            assert syn.synthesize_answer("Was the encrypted share backed up?", [node])["lead"].startswith(opener), kind

    @pytest.mark.parametrize("question, finding, other, said", [
        ("Which IP did the RDP session come from?", RDP_LOGON,
         ("A VPN session for jane.doe from 203.0.113.20 was opened on CORP-VPN01.", "CORP-VPN01"), "RDP logon from 203.0.113.5"),
        ("How large was the exfiltrated archive?", UPLOAD,
         ("The archive tool 7z.exe is installed under C:\\Program Files on CORP-FS01.", "CORP-FS01"), "uploaded to 203.0.113.9"),
        ("Where was the stolen data sent?", UPLOAD,
         ("The data share on CORP-FS01 was mapped by jane.doe at 2031-03-03 09:00 UTC.", "CORP-FS01"), "uploaded to 203.0.113.9"),
    ])
    def test_the_finding_about_the_described_event_still_leads_a_value_question(self, question, finding, other, said):
        """The stronger finding shares a word; the one about the described
        event leads, as before."""
        nodes = [_belief(1, other[0], host=other[1], confidence="CONFIRMED"),
                 _belief(2, finding[0], host=finding[1], confidence="LIKELY")]
        a = syn.synthesize_answer(question, nodes, weights=syn.belief_weights(nodes))
        assert a["verdict"] == "Lead finding" and said in a["lead"]

    @pytest.mark.parametrize("question, asked", [
        ("Did the SMB beacon reach the domain controller?", "Did reach the domain controller?"),
        ("Was the compromised RDP session closed?", "Was closed?"),
        ("Was the installed service signed?", "Was signed?"),
        ("Was the 1102 event logged after the RDP logon?", "Was logged after ?"),
        ("Hat der SMB-Beacon den Dom\u00e4nencontroller erreicht?", "Hat den Dom\u00e4nencontroller erreicht?"),
        ("Wurde der kompromittierte Dienst entfernt?", "Wurde entfernt?"),
        ("Wurde vom kompromittierten Konto aus auf CORP-FS01 zugegriffen?", "Wurde aus auf CORP-FS01 zugegriffen?"),
        # after a participle an -ly word or an irregular participle is a word of the phrase
        ("Was the compromised supply chain rebuilt?", "Was chain rebuilt?"),
        ("Were the deleted sent items recovered?", "Were items recovered?"),
    ])
    def test_the_predicate_loses_article_describing_words_and_head_noun(self, question, asked):
        assert syn._asked(question)[0].split() == asked.split()

    @pytest.mark.parametrize("question", [
        "", "Was data exfiltrated from CORP-WS01?", "Which accounts were created on CORP-WS01?",
        "Has the attacker deleted the logs?", "Were the files deleted by the attacker?",
        "Wurden die Dienste auf CORP-DC01 installiert?",
        # a describing word that is no act word
        "Was the shared drive encrypted?",
        # a function word after the describing word: no head noun follows it
        "Were the created and deleted accounts used?", "Was the SMB on CORP-DC01 disabled?",
    ])
    def test_a_question_without_a_described_act_is_its_own_predicate(self, question):
        assert syn._asked(question)[0] == question

    def test_every_name_that_can_describe_is_an_act_word(self):
        names = "|".join(syn._ACT_NAMES).split("|")
        assert len(names) == len(set(names))
        for name in names:
            assert sum(bool(rx.search(name)) for rx in syn._ACT_GROUPS) == 1, name
            assert syn._asked(f"Was the {name} beacon seen?")[0].split() == ["Was", "seen?"], name

    def test_the_shared_act_test_still_reads_a_describing_word(self):
        """Order and record-time links read relatedness, and a described act
        is related: only the Yes asks for more."""
        assert syn._shares_act("Did the SMB beacon reach the domain controller?", "SMB signing is disabled on CORP-WS01.")
        assert syn._shares_act("Was the deleted file recovered?", "The archive staging.7z was wiped from CORP-FS01.")

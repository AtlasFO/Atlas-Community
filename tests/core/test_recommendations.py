"""A recommendation is a belief-backed node: it names what it rests on, an
estate-wide one needs evidence beyond one host, restatements fold, and the
report's section is a projection of them."""
import json

import pytest

from core import claim_graph as cg
from core.recommendations import build_catalog, do_now, grouped, render_markdown


@pytest.fixture
def case(tmp_path):
    d = tmp_path / "case"
    (d / ".atlas").mkdir(parents=True)
    # The incident frame these rows are pinned in is the brief's statement.
    (d / "CASE.md").write_text("**Case ID:** case\n**System owner:** victim\n", encoding="utf-8")
    return d


def _claim(case, statement, host="", confidence="LIKELY", scope="host"):
    r = cg.add_claim(case, statement=statement, confidence=confidence,
                     host=host, scope=scope)
    assert r["success"], r
    return r["node_id"]


class TestRecording:
    def test_a_recommendation_names_its_basis(self, case):
        c = _claim(case, "toolx.exe was executed from the tempadmin profile",
                   host="FILESRV01", confidence="CONFIRMED")
        r = cg.add_recommendation(case, action="Isolate FILESRV01 from the network",
                                  phase="contain", scope="host", urgency="now",
                                  basis_ids=[c], rationale="lateral movement tool present")
        assert r["success"] and r["node_id"].startswith("R")
        node = cg.get_node(cg.load_graph(case), r["node_id"])
        assert node["kind"] == "recommendation"
        assert node["basis_ids"] == [c]
        assert node["confidence"] == "CONFIRMED"     # never stronger than its basis
        assert node["response_state"] == "open"
        assert node["host"] == "FILESRV01"
        edges = [e for e in cg.load_graph(case)["edges"] if e["to"] == r["node_id"]]
        assert edges and edges[0]["from"] == c and edges[0]["type"] == "derived_from"

    def test_a_basis_is_required_unless_it_is_prior_knowledge(self, case):
        r = cg.add_recommendation(case, action="Do something", phase="contain")
        assert not r["success"] and "basis_ids required" in r["error"]
        r = cg.add_recommendation(case, action="Do not power off affected hosts",
                                  phase="contain", urgency="now",
                                  source="prior_knowledge")
        assert r["success"]
        node = cg.get_node(cg.load_graph(case), r["node_id"])
        assert node["source"] == "prior_knowledge" and node["basis_ids"] == []

    def test_a_basis_must_be_a_current_belief(self, case):
        r = cg.add_recommendation(case, action="x", phase="contain", basis_ids=["C-9999"])
        assert not r["success"] and "not a claim or conclusion" in r["error"]

    def test_estate_scope_needs_evidence_beyond_one_host(self, case):
        c1 = _claim(case, "tempadmin account created", host="FILESRV01")
        r = cg.add_recommendation(case, action="Reset every domain credential",
                                  phase="eradicate", scope="estate", basis_ids=[c1])
        assert not r["success"] and "beyond one host" in r["error"]
        c2 = _claim(case, "the same account logged on to DC01", host="DC01")
        r = cg.add_recommendation(case, action="Reset every domain credential",
                                  phase="eradicate", scope="estate", basis_ids=[c1, c2])
        assert r["success"]
        assert cg.get_node(cg.load_graph(case), r["node_id"])["scope"] == "estate"

    def test_an_estate_scoped_belief_also_reaches(self, case):
        c = _claim(case, "ransomware encrypted shares on several servers",
                   scope="estate", confidence="CONFIRMED")
        r = cg.add_recommendation(case, action="Verify backups before any restore",
                                  phase="recover", scope="estate", basis_ids=[c])
        assert r["success"]

    def test_a_restatement_folds_into_the_existing_one(self, case):
        c = _claim(case, "x", host="FILESRV01")
        first = cg.add_recommendation(case, action="Isolate FILESRV01 from the network",
                                      phase="contain", basis_ids=[c])
        again = cg.add_recommendation(case, action="Network-isolate the host FILESRV01",
                                      phase="contain", basis_ids=[c])
        assert again["duplicate"] and again["node_id"] == first["node_id"]
        other = cg.add_recommendation(case, action="Re-image FILESRV01",
                                      phase="eradicate", basis_ids=[c])
        assert not other.get("duplicate")

    @pytest.mark.parametrize("field,value", [("phase", "panic"), ("scope", "galaxy"),
                                             ("urgency", "eventually"), ("source", "rumour")])
    def test_vocabularies_are_closed(self, case, field, value):
        kw = dict(action="x", phase="contain", source="prior_knowledge")
        kw[field] = value
        r = cg.add_recommendation(case, **kw)
        assert not r["success"] and f"invalid {field}" in r["error"]


class TestState:
    def test_done_and_dismissed_are_bookkeeping_not_belief_status(self, case):
        r = cg.add_recommendation(case, action="x", phase="contain",
                                  source="prior_knowledge")
        out = cg.set_recommendation_state(case, r["node_id"], "done", actor="alice")
        assert out["success"]
        node = cg.get_node(cg.load_graph(case), r["node_id"])
        assert node["response_state"] == "done"
        assert node["state_changed_by"] == "alice" and node["state_changed_at"]
        assert node["status"] == "new"      # the graph's own status is untouched
        assert not cg.set_recommendation_state(case, r["node_id"], "later")["success"]
        assert not cg.set_recommendation_state(case, "C-0001", "done")["success"]

    def test_a_dismissed_one_no_longer_blocks_a_restatement(self, case):
        r = cg.add_recommendation(case, action="Rotate the service password",
                                  phase="eradicate", source="prior_knowledge")
        cg.set_recommendation_state(case, r["node_id"], "dismissed")
        again = cg.add_recommendation(case, action="Rotate the service password",
                                      phase="eradicate", source="prior_knowledge")
        assert again["success"] and not again.get("duplicate")


class TestCatalog:
    def _plan(self, case):
        c_conf = _claim(case, "encryption ran on FILESRV01", host="FILESRV01", confidence="CONFIRMED")
        c_susp = _claim(case, "beaconing seen from WS07", host="WS07", confidence="SUSPECTED")
        ids = {}
        ids["later_conf"] = cg.add_recommendation(
            case, action="Review RDP exposure", phase="harden", urgency="later",
            basis_ids=[c_conf])["node_id"]
        ids["now_susp"] = cg.add_recommendation(
            case, action="Isolate WS07", phase="contain", urgency="now",
            basis_ids=[c_susp])["node_id"]
        ids["now_conf"] = cg.add_recommendation(
            case, action="Isolate FILESRV01", phase="contain", urgency="now",
            basis_ids=[c_conf])["node_id"]
        ids["prior"] = cg.add_recommendation(
            case, action="Do not pay the ransom", phase="escalate", urgency="now",
            source="prior_knowledge")["node_id"]
        return ids

    def test_ordering_open_urgency_basis_scope(self, case):
        ids = self._plan(case)
        cg.set_recommendation_state(case, ids["now_susp"], "done")
        order = [r["id"] for r in build_catalog(case)["recommendations"]]
        # open first; among open+now, the confirmed basis before prior knowledge;
        # later after now; done last
        assert order == [ids["now_conf"], ids["prior"], ids["later_conf"], ids["now_susp"]]

    def test_counts_and_do_now(self, case):
        ids = self._plan(case)
        cat = build_catalog(case)
        assert cat["total"] == 4 and cat["open"] == 4 and cat["open_now"] == 3
        assert cat["by_source"] == {"recorded": 3, "prior_knowledge": 1}
        assert cat["evidence_backed"] == 3
        assert {r["id"] for r in do_now(cat)} == {ids["now_conf"], ids["now_susp"], ids["prior"]}
        phases = [p for p, _ in grouped(cat)]
        assert phases == ["contain", "harden", "escalate"]   # lifecycle order, empties dropped

    def test_a_prior_knowledge_item_is_labelled_not_disguised(self, case):
        self._plan(case)
        rows = {r["id"]: r for r in build_catalog(case)["recommendations"]}
        prior = next(r for r in rows.values() if r["source"] == "prior_knowledge")
        assert prior["basis_confidence"] == "PRIOR" and prior["basis"] == []

    def test_a_recommendation_is_never_superseded_only_closed(self, case):
        """A recommendation leaves the plan through its state, never through
        supersession: the row is the responder's bookkeeping."""
        ids = self._plan(case)
        basis = cg.get_node(cg.load_graph(case), ids["later_conf"])["basis_ids"]
        sharper = cg.add_recommendation(
            case, action="Disable RDP on FILESRV01 until the exposure is reviewed",
            phase="harden", urgency="soon", basis_ids=basis)["node_id"]
        r = cg.supersede(case, ids["later_conf"], sharper, reason="sharper")
        assert not r["success"] and r["gate"] == "recommendation_state"
        assert cg.set_recommendation_state(case, ids["later_conf"], "dismissed")["success"]
        remaining = [r["id"] for r in build_catalog(case)["recommendations"] if r["state"] == "open"]
        assert ids["later_conf"] not in remaining and sharper in remaining

    def test_an_empty_case_is_an_empty_plan(self, tmp_path):
        cat = build_catalog(tmp_path / "nowhere")
        assert cat["total"] == 0 and cat["recommendations"] == []


class TestReportSection:
    def test_the_section_projects_the_plan_with_its_basis(self, case):
        c = _claim(case, "encryption ran on FILESRV01", host="FILESRV01", confidence="CONFIRMED")
        cg.add_recommendation(case, action="Isolate FILESRV01", phase="contain",
                              urgency="now", basis_ids=[c], rationale="stop the spread")
        cg.add_recommendation(case, action="Do not pay the ransom", phase="escalate",
                              source="prior_knowledge")
        text = "\n".join(render_markdown(build_catalog(case), "en"))
        assert "### Do now" in text and "**Isolate FILESRV01**" in text
        assert "recorded by the investigation" in text and "[CONFIRMED]" in text
        assert "stop the spread" in text
        assert "from prior knowledge" in text and "prior knowledge" in text.lower()

    def test_german_labels(self, case):
        cg.add_recommendation(case, action="Backups prüfen", phase="recover",
                              source="prior_knowledge")
        text = "\n".join(render_markdown(build_catalog(case), "de"))
        assert "### Wiederherstellen" in text and "aus Vorwissen" in text

    def test_a_host_report_shows_its_host_and_points_at_the_estate(self, case):
        c1 = _claim(case, "x", host="FILESRV01")
        c2 = _claim(case, "y", host="DC01")
        cg.add_recommendation(case, action="Isolate FILESRV01", phase="contain",
                              basis_ids=[c1], hosts=["FILESRV01"])
        cg.add_recommendation(case, action="Isolate DC01", phase="contain",
                              basis_ids=[c2], hosts=["DC01"])
        cg.add_recommendation(case, action="Reset every domain credential",
                              phase="eradicate", scope="estate", basis_ids=[c1, c2])
        cg.add_recommendation(case, action="Review the perimeter rules", phase="harden", scope="network",
                              source="prior_knowledge")
        text = "\n".join(render_markdown(build_catalog(case), "en",
                                         host="FILESRV01", report_scope="host"))
        assert "Isolate FILESRV01" in text and "Isolate DC01" not in text
        # A step that rests on this host's finding is this host's too, under
        # its own scope label; one that names no host is the case report's.
        assert "**Reset every domain credential** (estate, " in text
        assert "Review the perimeter rules" not in text
        assert "Steps for other hosts and for the case as a whole are in the case report (`" in text

    def test_dismissed_items_are_left_out_of_the_report(self, case):
        r = cg.add_recommendation(case, action="Rotate keys", phase="eradicate",
                                  source="prior_knowledge")
        cg.set_recommendation_state(case, r["node_id"], "dismissed")
        text = "\n".join(render_markdown(build_catalog(case), "en"))
        assert "Rotate keys" not in text


class TestDerivedFromFindingText:
    """Precautions derive from what a finding asserts, not from a word in it."""

    def test_a_tool_that_names_passwords_earns_no_precaution(self, case):
        from core.recommendations import derive_from_finding_text
        stmt = "Hacking toolset on the desktop: 12 shortcuts, among them Cain v2.5 (password recovery)"
        cid = _claim(case, stmt)
        out = derive_from_finding_text(case, cid, stmt)
        assert out["classes"] == [] and out["recorded"] == []
        assert build_catalog(case)["recommendations"] == []

    def test_dumped_credentials_earn_the_credential_precautions(self, case):
        from core.recommendations import derive_from_finding_text
        stmt = "NTDS.dit was dumped and the domain credentials harvested with secretsdump"
        cid = _claim(case, stmt)
        out = derive_from_finding_text(case, cid, stmt)
        assert "credential_compromise" in out["classes"] and out["recorded"]
        actions = {r["action"] for r in build_catalog(case)["recommendations"]}
        assert any("Reset the affected credentials" in a for a in actions)


class TestExamination:
    """Whose system the evidence comes from decides what a recommendation
    may be: on a victim's system examined after the fact the finding-derived
    precautions are recorded as on a live incident and a mitigation is a
    lesson (harden, later); on the device of the person under investigation
    nothing is recorded; the section says why in both languages, and the
    readiness advisory asks for no plan on a suspect's device."""

    MITIGATIONS = str(__import__("pathlib").Path(__file__).resolve().parents[2]
                      / "share" / ".common" / "mitre_mitigations.json")

    def _case(self, tmp_path, engagement="examination", owner="suspect"):
        d = tmp_path / "case"
        (d / ".atlas").mkdir(parents=True)
        lines = ["**Case ID:** X"]
        if engagement:
            lines.append(f"**Engagement:** {engagement}")
        if owner:
            lines.append(f"**System owner:** {owner}")
        (d / "CASE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return d

    def test_a_suspects_device_gets_no_finding_precaution(self, tmp_path):
        from core.recommendations import derive_from_finding_text
        d = self._case(tmp_path)
        c = _claim(d, "Files on the share were encrypted by the ransomware and a ransom note dropped",
                   host="FILESRV01", confidence="CONFIRMED")
        r = derive_from_finding_text(d, c, "Files on the share were encrypted by the ransomware",
                                     host="FILESRV01")
        assert r["recorded"] == [] and "suspect" in r["skipped"]
        assert build_catalog(d)["total"] == 0

    def test_an_examination_naming_a_subject_and_no_owner_gets_no_class_precaution(self, tmp_path):
        """The brief names a subject and no owner: the subject frame, the
        investigated person's device, examined after the fact. A finding's
        threat class records no host isolation there; nor does a brief
        naming no owner and no subject (neutral)."""
        from core.recommendations import derive_from_finding_text
        d = tmp_path / "subj"
        (d / ".atlas").mkdir(parents=True)
        for brief in ("**Case ID:** subj\n**Engagement:** examination\n**Subject:** Jane Doe\n",
                      "**Case ID:** subj\n**Engagement:** examination\n"):
            (d / "CASE.md").write_text(brief, encoding="utf-8")
            text = "The malware backdoor on CORP-WS01 beaconed to 203.0.113.9 (command and control)."
            c = _claim(d, text, host="CORP-WS01", confidence="CONFIRMED")
            r = derive_from_finding_text(d, c, text, host="CORP-WS01")
            assert r["recorded"] == [] and r.get("skipped"), brief
            assert not [x for x in build_catalog(d)["recommendations"] if x["action"].startswith("Isolate")]

    def test_a_victims_finding_precautions_survive_the_examination(self, tmp_path):
        """Examined after the fact, the owner's live estate still needs the
        steps the finding warrants; only the note and the order change."""
        from core.recommendations import derive_from_finding_text
        d = self._case(tmp_path, owner="victim")
        c = _claim(d, "Files on the share were encrypted by the ransomware and a ransom note dropped",
                   host="FILESRV01", confidence="CONFIRMED")
        r = derive_from_finding_text(d, c, "Files on the share were encrypted by the ransomware",
                                     host="FILESRV01")
        assert r["recorded"] and not r.get("skipped")
        e = self._case(tmp_path / "live", engagement="incident-response", owner="victim")
        c2 = _claim(e, "Files on the share were encrypted by the ransomware and a ransom note dropped",
                    host="FILESRV01", confidence="CONFIRMED")
        derive_from_finding_text(e, c2, "Files on the share were encrypted by the ransomware",
                                 host="FILESRV01")
        after = [(x["action"], x["phase"], x["urgency"]) for x in build_catalog(d)["recommendations"]]
        live = [(x["action"], x["phase"], x["urgency"]) for x in build_catalog(e)["recommendations"]]
        assert sorted(after) == sorted(live)

    def test_a_mitigation_is_a_lesson_for_a_victim_and_nothing_for_a_suspect(self, tmp_path):
        from core.recommendations import derive_from_claim
        d = self._case(tmp_path, owner="victim")
        c = _claim(d, "RDP brute force (T1110.001) against DC01 from 203.0.113.44 succeeded",
                   host="DC01", confidence="CONFIRMED")
        # a mitigation with nothing to act on is a reference, not a row
        assert derive_from_claim(d, c, mitigations_path=self.MITIGATIONS)["recorded"] == []
        _rows(d, c, [{"type": "account", "value": "admin", "side": "victim"}])
        r = derive_from_claim(d, c, mitigations_path=self.MITIGATIONS)
        assert r["recorded"], r
        rows = build_catalog(d)["recommendations"]
        assert rows and all(x["phase"] == "harden" and x["urgency"] == "later" for x in rows)
        assert do_now(build_catalog(d)) == []
        e = self._case(tmp_path / "suspect")
        c2 = _claim(e, "RDP brute force (T1110.001) against DC01 from 203.0.113.44 succeeded",
                    host="DC01", confidence="CONFIRMED")
        r2 = derive_from_claim(e, c2, mitigations_path=self.MITIGATIONS)
        assert r2["recorded"] == [] and "suspect" in r2["skipped"] and r2["techniques"]
        assert build_catalog(e)["total"] == 0

    def test_the_section_says_why_in_both_languages(self, tmp_path):
        d = self._case(tmp_path, owner="victim")
        cat = build_catalog(d)
        assert cat["engagement"] == "examination" and cat["system_owner"] == "victim"
        en = render_markdown(cat, "en")
        de = render_markdown(cat, "de")
        assert "examination after the fact" in en[0] and "still in service" in en[0]
        assert "nachträgliche Untersuchung" in de[0]
        assert not any("first-hour" in x and "no " in x for x in en)
        c = _claim(d, "RDP brute force (T1110.001) against DC01 succeeded", host="DC01")
        cg.add_recommendation(d, action="Retire the exposed RDP listener", phase="harden",
                              urgency="later", basis_ids=[c])
        lines = render_markdown(build_catalog(d), "en")
        assert "examination after the fact" in lines[0]
        assert any("Retire the exposed RDP listener" in x for x in lines)
        s = self._case(tmp_path / "suspect")
        en_s = render_markdown(build_catalog(s), "en")
        de_s = render_markdown(build_catalog(s), "de")
        assert "person under investigation" in en_s[0] and "examination" not in en_s[0]
        assert "beschuldigten Person" in de_s[0]

    def test_an_incident_on_a_victims_system_carries_no_note(self, tmp_path):
        d = self._case(tmp_path, engagement="incident-response", owner="victim")
        cat = build_catalog(d)
        assert cat["engagement"] == "incident-response" and cat["system_owner"] == "victim"
        lines = render_markdown(cat, "en")
        assert not any("examination" in x or "assume" in x for x in lines)

    def test_a_brief_naming_no_owner_states_the_neutral_frame_once(self, tmp_path):
        """No owner row: the neutral frame. No side is assumed, so the
        section says no remediation is addressed to an owner, once, and
        neither the examination note nor an owner assumption."""
        d = tmp_path / "case"
        (d / ".atlas").mkdir(parents=True)
        cat = build_catalog(d)
        assert cat["system_owner"] == "unknown" and cat["frame"] == "neutral"
        en = render_markdown(cat, "en")
        de = render_markdown(cat, "de")
        assert sum("no remediation is addressed to an owner" in x for x in en) == 1
        assert sum("keine Bereinigung an einen Eigentümer" in x for x in de) == 1
        assert not any("examination after the fact" in x or "assume the owner" in x for x in en)

    def test_the_readiness_advisory_asks_for_no_plan_on_a_suspects_device(self, tmp_path):
        from core.recommendations import report_readiness_advisories
        d = self._case(tmp_path)
        _claim(d, "The laptop was used by one local account", host="WS01", confidence="CONFIRMED")
        assert report_readiness_advisories(d, ["WS01"], 1) == []
        v = self._case(tmp_path / "victim", owner="victim")
        _claim(v, "The laptop was used by one local account", host="WS01", confidence="CONFIRMED")
        assert report_readiness_advisories(v, ["WS01"], 1)
        e = tmp_path / "incident"
        (e / ".atlas").mkdir(parents=True)
        _claim(e, "The laptop was used by one local account", host="WS01", confidence="CONFIRMED")
        assert report_readiness_advisories(e, ["WS01"], 1)

    def test_the_dashboard_catalog_carries_the_engagement_and_the_owner(self, tmp_path):
        from dashboard.read_models import recommendation_catalog
        d = self._case(tmp_path)
        cat = recommendation_catalog(d)
        assert cat["engagement"] == "examination" and cat["system_owner"] == "suspect"

    def test_a_named_subject_with_no_owner_gets_the_subject_note_and_no_advisory(self, tmp_path):
        """A brief that names a subject and no owner is the subject frame:
        the section opens with the subject note (it states no ownership the
        brief does not), never the examination note, and the readiness
        advisory asks for no plan. A stated victim stays an incident
        whoever else the brief names."""
        from core.recommendations import report_readiness_advisories, response_note_key
        from core.report_i18n import GLOSSARY, t
        assert all(GLOSSARY[lang].get("response_subject_note") for lang in ("en", "de"))
        assert t("response_subject_note", "en") != t("response_subject_note", "de")
        d = self._case(tmp_path, owner="")
        (d / "CASE.md").write_text((d / "CASE.md").read_text(encoding="utf-8") + "**Subject:** Jane Doe\n",
                                   encoding="utf-8")
        cat = build_catalog(d)
        assert (cat["frame"], cat["system_owner"], cat["engagement"]) == ("subject", "unknown", "examination")
        assert response_note_key(cat) == "response_subject_note"
        en, de = render_markdown(cat, "en"), render_markdown(cat, "de")
        assert en[0] == f"*{t('response_subject_note', 'en')}*" and "does not say whose device" in en[0]
        assert de[0] == f"*{t('response_subject_note', 'de')}*" and "sagt nicht, wem das Gerät" in de[0]
        assert not any("examination after the fact" in x or "assume the owner" in x
                       or "belongs to the person" in x for x in en)
        assert not any("nachträgliche Untersuchung" in x for x in de)
        _claim(d, "The laptop was used by one local account", host="WS01", confidence="CONFIRMED")
        assert report_readiness_advisories(d, ["WS01"], 1) == []
        v = self._case(tmp_path / "victim", owner="victim")
        (v / "CASE.md").write_text((v / "CASE.md").read_text(encoding="utf-8") + "**Subject:** Jane Doe\n",
                                   encoding="utf-8")
        assert response_note_key(build_catalog(v)) == "response_examination_note"
        _claim(v, "The laptop was used by one local account", host="WS01", confidence="CONFIRMED")
        assert report_readiness_advisories(v, ["WS01"], 1)




# ── objects, phases and the rows the batch derives ───────────────────────

def _rows(case, cid, rows):
    r = cg.set_claim_indicators(case, cid, rows)
    assert r["success"], r


def _brief(case, text):
    (case / "CASE.md").write_text(text, encoding="utf-8")


class TestObjects:
    def test_objects_come_from_typed_rows_and_an_objectless_step_waits_to_be_scoped(self, case):
        from core.recommendations import derive_from_finding_text
        c = _claim(case, "Data was exfiltrated to 198.51.100.7 and relay.example.net from FS01.", host="FS01", confidence="CONFIRMED")
        _rows(case, c, [{"type": "ip", "value": "198.51.100.7", "side": "attacker"},
                        {"type": "domain", "value": "relay.example.net", "side": "attacker"}])
        r = derive_from_finding_text(case, c, "Data was exfiltrated to 198.51.100.7 and relay.example.net from FS01.", host="FS01")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        block = [x for x in rows.values() if x["action"].startswith("Block the identified destinations")]
        assert block and block[0]["urgency"] == "now"
        assert block[0]["action"].endswith(": 198.51.100.7, relay.example.net")
        assert block[0]["objects"] == ["198.51.100.7", "relay.example.net"]
        # logs are preserved for a window, never for the finding's host; with
        # no dated row the step keeps its plain text and is not "to be scoped"
        preserve = [x for x in rows.values() if x["action"].startswith("Preserve proxy, firewall and DNS logs")]
        assert preserve and "FS01" not in preserve[0]["action"] and "to be scoped" not in preserve[0]["rationale"]
        # a malware finding without rows asserts the same act: the one block
        # row keeps the case's values and rests on both findings
        m = _claim(case, "A trojan was found on WS02.", host="WS02", confidence="LIKELY")
        derive_from_finding_text(case, m, "A trojan was found on WS02.", host="WS02")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        block = [x for x in rows.values() if x["act"] == "block"]
        assert len(block) == 1 and block[0]["objects"] == ["198.51.100.7", "relay.example.net"]
        assert block[0]["urgency"] == "now" and {b["id"] for b in block[0]["basis"]} == {c, m}
        isolate = [x for x in rows.values() if x["action"].startswith("Isolate affected systems")]
        assert isolate and isolate[0]["action"].endswith(": WS02") and isolate[0]["urgency"] == "now"

    def test_an_open_row_is_extended_in_place_and_a_done_row_gets_a_new_row(self, case):
        from core.recommendations import derive_from_finding_text
        text = "A trojan was found on WS02 and beaconed out."
        m = _claim(case, text, host="WS02", confidence="LIKELY")
        derive_from_finding_text(case, m, text, host="WS02")
        first = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        rid = next(i for i, x in first.items() if x["act"] == "block")
        assert first[rid]["urgency"] == "soon" and "to be scoped" in first[rid]["rationale"] and first[rid]["objects"] == []
        _rows(case, m, [{"type": "domain", "value": "c2.example.net", "side": "attacker"}])
        r = derive_from_finding_text(case, m, text, host="WS02")
        assert rid in r["folded"]
        after = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        assert after[rid]["objects"] == ["c2.example.net"] and after[rid]["urgency"] == "now"
        assert after[rid]["action"].endswith(": c2.example.net") and "to be scoped" not in after[rid]["rationale"]
        # closed rows keep their record: a new object makes a new row
        cg.set_recommendation_state(case, rid, "done", note="blocked at the perimeter")
        _rows(case, m, [{"type": "ip", "value": "203.0.113.5", "side": "attacker"}])
        r = derive_from_finding_text(case, m, text, host="WS02")
        assert rid not in r["folded"] and len(r["recorded"]) == 1
        new = {x["id"]: x for x in build_catalog(case)["recommendations"]}[r["recorded"][0]]
        assert "203.0.113.5" in new["objects"] and new["state"] == "open"
        assert {x["id"]: x for x in build_catalog(case)["recommendations"]}[rid]["objects"] == ["c2.example.net"]

    def test_decision_rows_keep_their_urgency_without_objects(self, case):
        from core.recommendations import derive_from_finding_text
        text = "Files were encrypted and a ransom note was left on FS01."
        c = _claim(case, text, host="FS01", confidence="CONFIRMED")
        derive_from_finding_text(case, c, text, host="FS01")
        rows = build_catalog(case)["recommendations"]
        decide = [x for x in rows if x["action"].startswith("Do not pay")]
        assert decide and decide[0]["urgency"] == "now" and "to be scoped" not in decide[0]["rationale"]

    def test_block_objects_never_include_an_own_asset(self, case):
        from core.recommendations import derive_from_finding_text
        # A victim's estate: the frame in which class precautions are recorded.
        _brief(case, "# Case: X\n\n**Case ID:** X\n**System owner:** victim\n\n## Evidence\n\n"
               "| Label | Kind | Path |\n|---|---|---|\n| FS01 | disk | fs01.E01 |\n")
        text = "Data was exfiltrated to 198.51.100.7 from FS01."
        c = _claim(case, text, host="FS01", confidence="CONFIRMED")
        _rows(case, c, [{"type": "ip", "value": "198.51.100.7", "side": "attacker"},
                        {"type": "host", "value": "FS01", "side": "attacker"}])
        derive_from_finding_text(case, c, text, host="FS01")
        block = [x for x in build_catalog(case)["recommendations"] if x["action"].startswith("Block the identified")]
        assert block and "FS01" not in block[0]["objects"] and block[0]["objects"] == ["198.51.100.7"]


class TestMitigations:
    def test_one_row_per_technique_with_objects_and_none_without(self, case):
        from core.recommendations import derive_from_claim, hardening_references
        c = _claim(case, "Valid accounts were used for access (T1078) on DC01.", host="DC01", confidence="CONFIRMED")
        assert derive_from_claim(case, c)["recorded"] == []            # no objects: no row
        _rows(case, c, [{"type": "account", "value": "jane", "side": "victim"},
                        {"type": "account", "value": "svc.backup01", "side": "attacker"}])
        r = derive_from_claim(case, c)
        assert len(r["recorded"]) == 1
        row = {x["id"]: x for x in build_catalog(case)["recommendations"]}[r["recorded"][0]]
        assert row["phase"] == "harden" and row["urgency"] == "later"
        assert row["action"].startswith("Harden the accounts the finding names against T1078: jane, svc.backup01 (M1")
        assert "MITRE ATT&CK mitigation M1" in row["rationale"] and row["objects"] == ["jane", "svc.backup01"]
        refs = hardening_references(case)
        assert refs and "T1078: M1" in refs[0] and refs[0].startswith("*Hardening references")


class TestTypedRowRows:
    def test_preservation_requests_and_victims_in_the_subject_frame(self, case):
        from core.recommendations import derive_from_typed_rows
        _brief(case, "# Case: X\n\n**Case ID:** X\n**Engagement:** examination\n**System owner:** suspect\n")
        c = _claim(case, "The subject mailed the plan to a contact and named a target.", host="LAPTOP", confidence="CONFIRMED")
        _rows(case, c, [{"type": "email", "value": "subj@gmail.com", "side": "subject"},
                        {"type": "email", "value": "contact@custom.example", "side": "third_party"},
                        {"type": "account", "value": "target.person", "side": "victim"}])
        r = derive_from_typed_rows(case, c)
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        actions = [rows[i]["action"] for i in r["recorded"]]
        assert any(a == "Have law enforcement or counsel request preservation from Google: subj@gmail.com" for a in actions)
        assert any("the mail provider of custom.example (identify it from its MX records): contact@custom.example" in a for a in actions)
        victim = [rows[i] for i in r["recorded"] if rows[i]["phase"] == "escalate"]
        assert victim and victim[0]["action"].endswith("for notification: target.person") and victim[0]["urgency"] == "now"
        assert all(rows[i]["phase"] in ("investigate", "escalate") for i in r["recorded"])
        assert derive_from_typed_rows(case, c)["recorded"] == []       # idempotent

    def test_a_provider_held_subject_value_is_requested_in_the_incident_frame_too(self, case):
        from core.recommendations import derive_from_typed_rows
        _brief(case, "# Case: X\n\n**Case ID:** X\n**System owner:** victim\n**Subject:** J. Doe\n")
        c = _claim(case, "The insider mailed documents out.", host="PC01", confidence="CONFIRMED")
        _rows(case, c, [{"type": "email", "value": "jdoe@example.org", "side": "subject"},
                        {"type": "file", "value": "plans.docx", "side": "victim"}])
        r = derive_from_typed_rows(case, c)
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        assert len(r["recorded"]) == 1 and rows[r["recorded"][0]]["phase"] == "investigate"
        assert "the mail provider of example.org" in rows[r["recorded"][0]]["action"]


class TestNextSteps:
    def test_open_parts_become_investigate_rows_that_close_when_answered(self, case):
        from core.investigation_tasks import load_tasks, reconcile_case_md, save_tasks
        from core.recommendations import derive_next_steps
        _brief(case, "**Case ID:** X\n\n## Investigation Requests\n"
                     "- Baseline — the operating system and the time zone of the workstation.\n")
        reconcile_case_md(case)
        r = derive_next_steps(case)
        assert len(r["recorded"]) == 1
        row = {x["id"]: x for x in build_catalog(case)["recommendations"]}[r["recorded"][0]]
        assert row["phase"] == "investigate" and row["source"] == "gap" and row["urgency"] == "soon"
        assert row["action"].startswith("Answer the open parts of the request 'Baseline") and row["objects"]
        assert derive_next_steps(case)["recorded"] == []               # folded, not doubled
        store = load_tasks(case)
        for p in store["tasks"][0]["parts"]:
            p["status"] = "answered"
        save_tasks(case, store)
        r2 = derive_next_steps(case)
        assert r2["closed"] == [row["id"]]
        assert {x["id"]: x for x in build_catalog(case)["recommendations"]}[row["id"]]["state"] == "done"


class TestCoverageWarning:
    def test_a_finding_without_a_step_is_listed_and_a_step_quiets_it(self, case):
        from core.recommendations import coverage_warning
        c = _claim(case, "Persistence via a scheduled task (T1053.005) on WS01.", host="WS01", confidence="CONFIRMED")
        w = coverage_warning(case)
        assert c in w and "claim.add_indicators" in w and "add objects" not in w
        cg.add_recommendation(case, action="Remove the scheduled task on WS01", phase="eradicate",
                              scope="host", urgency="now", basis_ids=[c])
        assert coverage_warning(case) == ""


class TestPhases:
    def test_investigate_is_a_phase_ordered_by_frame(self, case):
        from core.recommendations import order_key
        c = _claim(case, "A finding on WS01.", host="WS01", confidence="CONFIRMED")
        ids = {}
        for phase in ("harden", "investigate", "contain", "escalate"):
            r = cg.add_recommendation(case, action=f"Step in {phase} on WS01", phase=phase,
                                      scope="host", urgency="soon", basis_ids=[c])
            assert r["success"], r
            ids[phase] = r["node_id"]
        rows = build_catalog(case)["recommendations"]
        by_phase = lambda frame: [x["phase"] for x in sorted(rows, key=lambda x: order_key(x, frame))]
        assert by_phase("incident") == ["contain", "investigate", "harden", "escalate"]
        assert by_phase("subject") == ["investigate", "escalate", "contain", "harden"]
        text = "\n".join(render_markdown(build_catalog(case), "en"))
        assert "### Next investigative steps" in text
        assert "### Nächste Ermittlungsschritte" in "\n".join(render_markdown(build_catalog(case), "de"))
        assert not cg.add_recommendation(case, action="x", phase="triage", scope="host", urgency="soon", basis_ids=[c])["success"]

    def test_a_gap_row_needs_no_basis_and_objects_are_capped_in_the_text(self, case):
        from core.recommendations import action_text
        r = cg.add_recommendation(case, action="Examine the pagefile", phase="investigate", scope="host",
                                  urgency="soon", source="gap", rationale="unit x is unexamined at report time")
        assert r["success"]
        assert action_text("Block", [f"v{i}" for i in range(10)]) == "Block: v0, v1, v2, v3, v4, v5, v6, v7 and 2 more"
        assert action_text("Block", [f"v{i}" for i in range(9)], "de").endswith("und 1 weitere")



class TestFoldingRules:
    def test_preservation_requests_to_different_providers_stay_apart(self, case):
        from core.recommendations import derive_from_typed_rows
        _brief(case, "# Case: X\n\n**Case ID:** X\n**Engagement:** examination\n**System owner:** suspect\n")
        c = _claim(case, "The subject used two mailboxes.", host="LAPTOP", confidence="CONFIRMED")
        _rows(case, c, [{"type": "email", "value": "jdoe@gmail.com", "side": "subject"},
                        {"type": "email", "value": "jdoe@outlook.com", "side": "subject"},
                        {"type": "email", "value": "a@one.example", "side": "subject"},
                        {"type": "email", "value": "b@two.example", "side": "subject"}])
        r = derive_from_typed_rows(case, c)
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        actions = sorted(rows[i]["action"] for i in r["recorded"])
        assert len(actions) == 4
        assert any(a.endswith("from Google: jdoe@gmail.com") for a in actions)
        assert any(a.endswith("from Microsoft: jdoe@outlook.com") for a in actions)
        assert any("of one.example" in a and a.endswith(": a@one.example") for a in actions)
        assert any("of two.example" in a and a.endswith(": b@two.example") for a in actions)

    def test_a_basis_after_closure_opens_a_new_row_and_a_mandatory_one_stays_mandatory(self, case):
        from core.recommendations import coverage_warning, derive_from_finding_text
        text = "Credentials were stolen from WS01 (T1003)."
        c1 = _claim(case, text, host="WS01", confidence="CONFIRMED")
        _rows(case, c1, [{"type": "account", "value": "jane", "side": "victim"}])
        derive_from_finding_text(case, c1, text, host="WS01")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        reset = next(i for i, x in rows.items() if x["action"].startswith("Reset the affected credentials"))
        cg.set_recommendation_state(case, reset, "done", note="reset on the day")
        # the same indication again: folds, nothing changes
        again = "The stolen credentials of jane were reused on WS01 (T1003)."
        c2 = _claim(case, again, host="WS01", confidence="CONFIRMED")
        _rows(case, c2, [{"type": "account", "value": "jane", "side": "victim"}])
        r = derive_from_finding_text(case, c2, again, host="WS01")
        assert reset in r["folded"]
        # new evidence after closure: a new open row, and the warning names the new claim until then
        c3 = _claim(case, "Domain-admin hashes were stolen from DC01 (T1003).", host="DC01", confidence="CONFIRMED")
        _rows(case, c3, [{"type": "account", "value": "svc.backup01", "side": "victim"}])
        r = derive_from_finding_text(case, c3, "Credentials were stolen from DC01 (T1003).", host="DC01")
        new = [i for i in r["recorded"] if build_catalog(case)["recommendations"] and
               {x["id"]: x for x in build_catalog(case)["recommendations"]}[i]["action"].startswith("Reset the affected credentials")]
        assert new and new[0] != reset
        assert coverage_warning(case) == ""
        # a done mandatory escalation: a later indication gets its own mandatory row
        v1 = _claim(case, "The notes describe the planned shooting at the school.", host="LAPTOP", confidence="CONFIRMED")
        derive_from_finding_text(case, v1, "The notes describe the planned shooting at the school.", host="LAPTOP")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        esc = next(i for i, x in rows.items() if x["mandatory"] and "planned violence" in x["action"])
        cg.set_recommendation_state(case, esc, "done", note="passed to the police")
        v2 = _claim(case, "The chats describe the planned bombing of the station.", host="LAPTOP", confidence="CONFIRMED")
        r = derive_from_finding_text(case, v2, "The chats describe the planned bombing of the station.", host="LAPTOP")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        fresh = [rows[i] for i in r["recorded"] if "planned violence" in rows[i]["action"]]
        assert fresh and fresh[0]["mandatory"] and fresh[0]["state"] == "open" and fresh[0]["id"] != esc

    def test_an_extended_row_keeps_every_object_in_its_text(self, case):
        from core.recommendations import derive_from_finding_text
        text = "A trojan on WS02 beaconed out."
        m = _claim(case, text, host="WS02", confidence="LIKELY")
        _rows(case, m, [{"type": "ip", "value": "198.51.100.7", "side": "attacker"}])
        derive_from_finding_text(case, m, text, host="WS02")
        _rows(case, m, [{"type": "ip", "value": "203.0.113.9", "side": "attacker"}])
        derive_from_finding_text(case, m, text, host="WS02")
        row = next(x for x in build_catalog(case)["recommendations"] if x["act"] == "block")
        assert row["objects"] == ["198.51.100.7", "203.0.113.9"]
        assert row["action"].endswith(": 198.51.100.7, 203.0.113.9")

    def test_next_step_rows_for_different_units_and_requests_stay_apart(self, case):
        from core.investigation_tasks import reconcile_case_md
        from core.recommendations import derive_next_steps
        _brief(case, "**Case ID:** X\n\n## Investigation Requests\n"
                     "- Timeline — the first and the last event on the workstation.\n"
                     "- Timeline — the first and the last event on the server.\n")
        reconcile_case_md(case)
        r = derive_next_steps(case)
        assert len(r["recorded"]) == 2
        assert cg.add_recommendation(case, action="Examine C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", phase="investigate",
                                     scope="host", urgency="soon", source="gap", fold_exact=True)["node_id"] != \
            cg.add_recommendation(case, action="Examine C:\\Windows\\System32\\winevt\\Logs\\System.evtx", phase="investigate",
                                  scope="host", urgency="soon", source="gap", fold_exact=True)["node_id"]

    def test_the_owners_own_mailbox_gets_a_legal_hold_not_legal_process(self, case):
        from core.recommendations import derive_from_typed_rows
        _brief(case, "# Case: X\n\n**Case ID:** X\n**System owner:** victim\n\n## Hosts\n\n"
                     "| Host | IP | Domain |\n|---|---|---|\n| MAIL01 | 192.0.2.5 | corp.example |\n")
        c = _claim(case, "Mail was forwarded from the executive's mailbox to an outside address.", host="MAIL01", confidence="CONFIRMED")
        # the analyst sided the executive's mailbox as a third party's; its domain is the owner's
        _rows(case, c, [{"type": "email", "value": "ceo@corp.example", "side": "third_party"},
                        {"type": "email", "value": "outside@other.example", "side": "third_party"}])
        r = derive_from_typed_rows(case, c)
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        actions = [rows[i]["action"] for i in r["recorded"]]
        assert any(a.startswith("Place the owner's own mailboxes and accounts under legal hold: ceo@corp.example") for a in actions)
        assert not any("corp.example (identify" in a for a in actions)
        assert any("of other.example" in a for a in actions)

    def test_the_german_preservation_text_declines_the_article(self, case):
        from core.recommendations import derive_from_typed_rows
        _brief(case, "# Case: X\n\n**Case ID:** X\n**Report language:** de\n**Engagement:** examination\n**System owner:** suspect\n")
        c = _claim(case, "Zwei Postfächer wurden benutzt.", host="LAPTOP", confidence="CONFIRMED")
        _rows(case, c, [{"type": "email", "value": "x@gmail.com", "side": "subject"},
                        {"type": "email", "value": "y@custom.example", "side": "subject"}])
        r = derive_from_typed_rows(case, c, "de")
        rows = {x["id"]: x for x in build_catalog(case)["recommendations"]}
        actions = [rows[i]["action"] for i in r["recorded"]]
        assert any("Beweissicherung bei Google anfordern lassen: x@gmail.com" in a for a in actions)
        assert any("Beweissicherung beim Mailanbieter von custom.example (über die MX-Einträge ermitteln) anfordern lassen: y@custom.example" in a for a in actions)

    def test_the_universal_precaution_names_system_hosts_only(self, tmp_path):
        from core.evidence_links import empty_links, save_evidence_links
        from core.ir_playbook import seed_from_intake
        d = tmp_path / "CASE"
        (d / ".atlas").mkdir(parents=True)
        (d / "CASE.md").write_text("# Case: X\n\n**Case ID:** X\n**System owner:** victim\n\n## Hosts\n\n"
                                   "| Host | IP |\n|---|---|\n| MEDIA#1 | - |\n| MEDIA#3 part1 | - |\n\n"
                                   "## Prior knowledge\n\nWe suspect ransomware; files were encrypted.\n", encoding="utf-8")
        links = empty_links("X")
        links["entries"] += [{"label": "PC", "kind": "disk", "path": "pc.E01", "host": "PC"},
                             {"label": "MEDIA#1", "kind": "disk", "path": "media1.dd", "host": "MEDIA#1"},
                             {"label": "capture", "kind": "pcap", "path": "c.pcap", "host": ""}]
        save_evidence_links(d, links)
        # no baseline, no memory or live evidence: the claim hosts that match a disk entry stand in
        _claim(d, "A logon on PC.", host="PC")
        _claim(d, "Files on MEDIA#1.", host="MEDIA#1")
        _claim(d, "A note about SRV9.", host="SRV9")
        seed_from_intake(d)
        row = next(x for x in build_catalog(d)["recommendations"] if x["action"].startswith("Preserve volatile state"))
        assert sorted(row["objects"]) == ["MEDIA#1", "PC"]
        # with a baseline installation the systems are the installations alone
        folder = d / "analysis" / "baseline"
        folder.mkdir(parents=True)
        (folder / "pc.json").write_text(json.dumps({"installation": "pc", "identity": {"computer_name": "PC"}}), encoding="utf-8")
        seed_from_intake(d)
        row = {x["id"]: x for x in build_catalog(d)["recommendations"]}[row["id"]]
        assert row["objects"] == ["PC"] and row["action"].endswith(": PC")


class TestExaminationFollowups:
    """On a device examined after the fact the follow-ups the findings open
    come before lessons for the owner, and the pre-report check asks for
    them when findings name a third party's records and none rests on any
    finding."""

    def _case(self, tmp_path, engagement="examination"):
        d = tmp_path / "case"
        (d / ".atlas").mkdir(parents=True)
        lines = ["**Case ID:** X", "**System owner:** victim"]
        if engagement:
            lines.append(f"**Engagement:** {engagement}")
        (d / "CASE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return d

    def _plan(self, d):
        strong = _claim(d, "A tool was installed on WS01.", host="WS01", confidence="CONFIRMED")
        weak = _claim(d, "The account owner logged on from the tool.", host="WS01", confidence="LIKELY")
        for phase, basis in (("harden", strong), ("contain", strong), ("investigate", weak), ("escalate", weak)):
            r = cg.add_recommendation(d, action=f"Step in {phase} on WS01", phase=phase,
                                      scope="host", urgency="soon", basis_ids=[basis])
            assert r["success"], r
        cat = build_catalog(d)
        return [r["phase"] for r in cat["recommendations"]], [p for p, _ in grouped(cat)]

    def test_follow_ups_come_first_on_an_examination_only(self, tmp_path):
        flat, groups = self._plan(self._case(tmp_path / "exam"))
        assert flat == ["investigate", "escalate", "harden", "contain"]
        assert groups == ["investigate", "escalate", "harden", "contain"]
        flat, groups = self._plan(self._case(tmp_path / "ir", engagement=""))
        assert flat == ["contain", "harden", "investigate", "escalate"]
        assert groups == ["contain", "investigate", "harden", "escalate"]

    def test_the_report_section_follows_the_examination_order(self, tmp_path):
        d = self._case(tmp_path)
        self._plan(d)
        text = "\n".join(render_markdown(build_catalog(d), "en"))
        assert text.index("### Next investigative steps") < text.index("### Escalate") < text.index("### Contain")

    def test_the_warning_asks_for_follow_ups_until_one_rests_on_a_finding(self, tmp_path):
        from core.recommendations import followup_warning
        d = self._case(tmp_path)
        quiet = _claim(d, "A scheduled task ran from 192.168.1.20 on WS01.", host="WS01", confidence="CONFIRMED")
        assert followup_warning(d) == ""
        named = _claim(d, "The user sent the file to drop@example.org from WS01.", host="WS01", confidence="LIKELY")
        typed = _claim(d, "The local account ran the tool on WS01.", host="WS01", confidence="CONFIRMED")
        _rows(d, typed, [{"type": "account", "value": "tempadmin", "side": "victim"}])
        w = followup_warning(d)
        assert typed in w and named in w and quiet not in w and "claim.record_recommendation" in w
        assert w.index(typed) < w.index(named)          # CONFIRMED first
        cg.add_recommendation(d, action="Harden WS01", phase="harden", scope="host", urgency="later", basis_ids=[typed])
        assert followup_warning(d)                       # a lesson is no answer
        cg.add_recommendation(d, action="Identify the holder of drop@example.org", phase="investigate",
                              scope="host", urgency="soon", basis_ids=[named])
        assert followup_warning(d) == ""

    def test_the_warning_is_silent_outside_an_examination(self, tmp_path):
        from core.recommendations import followup_warning
        d = self._case(tmp_path, engagement="")
        _claim(d, "The user sent the file to drop@example.org from WS01.", host="WS01", confidence="CONFIRMED")
        assert followup_warning(d) == ""


class TestBasisOutlived:
    """A step rests on current beliefs: a revision carries it to the
    successor, a withdrawal leaves it held back for review, never in Do
    now, with the withdrawal reason in the report."""

    def test_supersede_carries_the_basis(self, case):
        old = _claim(case, "Service PSEXESVC installed on WS01.", host="WS01", confidence="CONFIRMED")
        new = _claim(case, "Service PSEXESVC installed on WS01 at 12:00 UTC by admin.", host="WS01", confidence="CONFIRMED")
        rid = cg.add_recommendation(case, action="Remove the service on WS01", phase="eradicate", scope="host",
                                    urgency="now", basis_ids=[old])["node_id"]
        assert cg.supersede(case, old, new, reason="sharper statement")["success"]
        row = next(r for r in build_catalog(case)["recommendations"] if r["id"] == rid)
        assert [b["id"] for b in row["basis"]] == [new] and row["basis_confidence"] == "CONFIRMED"
        assert not row["basis_lost"]
        assert load_graph_rec(case, rid)["basis_carried_from"] == [old]

    def test_a_withdrawn_basis_holds_the_step_back(self, case):
        from core.recommendations import basis_lost_warning
        c = _claim(case, "A beacon ran on WS01.", host="WS01", confidence="CONFIRMED")
        rid = cg.add_recommendation(case, action="Isolate WS01 from the network", phase="contain", scope="host",
                                    urgency="now", basis_ids=[c])["node_id"]
        assert cg.supersede(case, c, reason="the beacon was the backup agent's heartbeat")["success"]
        cat = build_catalog(case)
        row = next(r for r in cat["recommendations"] if r["id"] == rid)
        assert row["basis_lost"] and row["basis_confidence"] == "UNCONFIRMED"
        assert do_now(cat) == []
        text = "\n".join(render_markdown(cat, "en"))
        assert "### Rests on withdrawn findings — review before acting" in text
        assert "backup agent's heartbeat" in text and "### Do now" not in text
        assert rid in basis_lost_warning(case)
        cg.set_recommendation_state(case, rid, "dismissed", actor="analyst", note="the finding was withdrawn")
        assert basis_lost_warning(case) == ""


def load_graph_rec(case, rid):
    return cg.load_graph(case)["nodes"][rid]


class TestDefiningTechniqueAtDerivation:
    """The precautions read the validated techniques of the finding the claim
    was recorded from; without that finding the prose reading stands."""

    STMT = "export.zip is an encrypted (password-protected) archive recovered from the transfer"

    def _claim_from_finding(self, case, tmp_path, techniques):
        from core.execution_log import ExecutionLog
        log = ExecutionLog()
        log.configure("CASE-A", str(tmp_path / "trace.json"))
        fid = log.record_finding(self.STMT, "LIKELY", "net.export_objects",
                                 gate_metadata={"validated_techniques": techniques})
        cid = _claim(case, self.STMT)
        g = cg.load_graph(case)
        g["nodes"][cid]["source_finding_call_id"] = fid
        cg.save_graph(case, g)
        return log, cid

    def test_other_techniques_veto_the_weak_form(self, case, tmp_path):
        from unittest.mock import patch
        from core.recommendations import derive_from_finding_text
        log, cid = self._claim_from_finding(case, tmp_path, [
            {"technique_id": "T1041"}, {"technique_id": "T1005"}])
        with patch("core.execution_log.log", log):
            out = derive_from_finding_text(case, cid, self.STMT)
        assert "ransomware" not in out["classes"] and out["recorded"] == []

    def test_unsupported_techniques_do_not_count(self, case, tmp_path):
        from unittest.mock import patch
        from core.recommendations import derive_from_finding_text
        log, cid = self._claim_from_finding(case, tmp_path, [
            {"technique_id": "T1486", "relevance": "unsupported"}, {"technique_id": "T1005"}])
        with patch("core.execution_log.log", log):
            out = derive_from_finding_text(case, cid, self.STMT)
        assert "ransomware" not in out["classes"]

    def test_no_source_finding_keeps_the_prose_reading(self, case):
        from core.recommendations import derive_from_finding_text
        cid = _claim(case, self.STMT)
        out = derive_from_finding_text(case, cid, self.STMT)
        assert "ransomware" in out["classes"]


# ── next steps: what prints, what reopens, what the work order owes ──────
# Invented fixtures only (CORP-WS01..03, CORP-DC01, jane.doe, dates in 2031).

EVTX = "evidence/corp-ws01/Security.evtx"
FWLOG = "evidence/corp-ws02_fw.csv"


def _md(case, **kw):
    return "\n".join(render_markdown(build_catalog(case), **kw))


def _row_by_id(case, nid):
    return {x["id"]: x for x in build_catalog(case)["recommendations"]}[nid]


def _request(case):
    from core.investigation_tasks import reconcile_case_md
    _brief(case, "**Case ID:** X\n\n## Investigation Requests\n"
                 "- Baseline — the operating system and the time zone of the workstation.\n")
    reconcile_case_md(case)


def _set_parts(case, status, only=None):
    from core.investigation_tasks import load_tasks, save_tasks
    store = load_tasks(case)
    for i, p in enumerate(store["tasks"][0]["parts"]):
        if only is None or i in only:
            p["status"] = status
    save_tasks(case, store)
    return len(store["tasks"][0]["parts"])


def _units(monkeypatch, *paths):
    monkeypatch.setattr("core.coverage_ledger.open_units",
                        lambda case_dir, limit=12: [{"path": p, "status": "unseen"} for p in paths])


@pytest.fixture
def order(case, monkeypatch):
    """The case's trace as the module log, and a log file a planned read targets."""
    from core.execution_log import ExecutionLog
    for sub in ("analysis", "evidence"):
        (case / sub).mkdir()
    (case / FWLOG).write_text("date,time,desc\n", encoding="utf-8")
    log = ExecutionLog()
    log.configure("CASE-A", str(case / "analysis" / "CASE-A_trace.json"), save_session=False)
    monkeypatch.setattr("core.execution_log.log", log)
    return log


def _ledger(case, units):
    """The case's coverage ledger with these units: path -> the fields that
    differ from an unseen unit."""
    from core.coverage_ledger import ledger_path
    ledger_path(case).write_text(json.dumps({"units": {
        f"u{i}": {"id": f"u{i}", "path": path, "kind": "file", "status": "unseen", **fields}
        for i, (path, fields) in enumerate(units.items())}}), encoding="utf-8")


def _read(log, tool, args, ok=True):
    from core.execution_log import args_record
    cid = log.record_tool_call(f"<py>:{tool}", ok, False, 0, 0 if ok else 1,
                               stderr="" if ok else "cannot open the file", stdout_excerpt="out" if ok else "")
    log.annotate_tool_call(cid, args=args_record(args), mcp_tool=tool)
    log.close_items_for_call(tool, args, [log.index().by_call_id[cid]])


def _questions(case, statuses):
    (case / ".atlas" / "investigation_tasks.json").write_text(json.dumps(
        {"tasks": [{"id": t, "status": s, "text": f"question {t}"} for t, s in statuses.items()]}),
        encoding="utf-8")


class TestRunClosedSteps:
    def test_a_step_the_run_closed_is_counted_not_listed(self, case):
        from core.recommendations import derive_next_steps
        _request(case)
        nid = derive_next_steps(case)["recorded"][0]
        assert "Answer the open parts" in _md(case)
        _set_parts(case, "answered")
        assert derive_next_steps(case)["closed"] == [nid]
        md = _md(case)
        assert "Answer the open parts" not in md and "— done" not in md
        assert "*1 investigative step(s) recorded during the run closed with their source" in md
        assert "completed" not in md and "No recommendations were recorded" not in md
        host = _md(case, host="CORP-WS01", report_scope="host")
        assert "Answer the open parts" not in host and "closed with their source" not in host
        row = _row_by_id(case, nid)
        assert row["state"] == "done" and row["state_changed_by"] == "atlas"     # the catalogue keeps it
        de = _md(case, language="de")
        assert "mit ihrer Quelle geschlossen" in de and "abgeschlossen" not in de and ": 1.*" in de

    def test_a_persons_close_and_a_mandatory_close_print_with_their_note(self, case, monkeypatch):
        from core.recommendations import derive_from_finding_text, derive_next_steps
        _units(monkeypatch, EVTX)
        unit = derive_next_steps(case)["recorded"][0]
        assert cg.set_recommendation_state(case, unit, "done", actor="jane.doe",
                                           note="read by hand from the write-blocked disk")["success"]
        v = _claim(case, "The notes describe the planned shooting at the school.", host="LAPTOP", confidence="CONFIRMED")
        must = derive_from_finding_text(case, v, "The notes describe the planned shooting at the school.",
                                        host="LAPTOP")["recorded"][0]
        assert _row_by_id(case, must)["mandatory"]
        assert cg.set_recommendation_state(case, must, "done", actor="investigation",
                                           note="reported to the duty officer by phone")["success"]
        out = derive_next_steps(case)
        assert out["reopened"] == [] and out["recorded"] == [] and _row_by_id(case, unit)["state"] == "done"
        md = _md(case)
        assert "done: read by hand from the write-blocked disk" in md
        assert "done: reported to the duty officer by phone" in md
        assert "closed with their source" not in md

    def test_a_step_the_run_closed_reopens_while_its_source_is_open(self, case, monkeypatch):
        from core.recommendations import derive_next_steps
        _units(monkeypatch, EVTX)
        _request(case)
        req, unit = derive_next_steps(case)["recorded"]
        # The model closes the unit's step while the unit is unread; the
        # request is answered, then its parts reopen with the same text.
        cg.set_recommendation_state(case, unit, "done", actor="investigation",
                                    note="the event log was covered by the timeline", run="model")
        _set_parts(case, "answered")
        out = derive_next_steps(case)
        assert out["closed"] == [req] and out["reopened"] == [unit]
        parts = _set_parts(case, "open")
        out = derive_next_steps(case)
        assert out["reopened"] == [req] and out["recorded"] == [] and out["closed"] == []
        md = _md(case)
        assert md.count("**Examine " + EVTX) == 1 and md.count("Answer the open parts") == 1
        assert "— done" not in md and "closed with their source" not in md
        assert _row_by_id(case, unit)["state"] == "open" and _row_by_id(case, unit)["state_note"] == ""
        # What the reopening overrides stays in the rationale the line prints.
        assert ("reopened at report time: the unit is still unexamined; closed earlier by investigation: "
                "the event log was covered by the timeline") in md
        tail = ("; reopened at report time: the request has open parts; closed earlier by atlas: "
                "the request's parts were answered afterwards")
        assert _row_by_id(case, req)["rationale"].endswith(tail)
        # A later pass reads the same sources: nothing closes, nothing doubles,
        # and a rationale rebuilt for fewer parts keeps the reopening.
        assert parts >= 2
        _set_parts(case, "answered", only={0})
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["reopened"] == [] and out["recorded"] == []
        row = _row_by_id(case, req)
        assert len(row["objects"]) == parts - 1 and row["rationale"].endswith(tail)

    def test_a_closed_step_beside_an_open_twin_stays_closed(self, case):
        from core.recommendations import derive_next_steps
        _request(case)
        nid = derive_next_steps(case)["recorded"][0]
        cg.set_recommendation_state(case, nid, "done", actor="atlas", note="the request's parts were answered afterwards",
                                    run="source")
        g = cg.load_graph(case)
        twin = dict(g["nodes"][nid], id="R-9001", response_state="open", state_changed_by="", state_by_run="",
                    state_note="")
        g["nodes"]["R-9001"] = twin
        cg.save_graph(case, g)
        out = derive_next_steps(case)
        assert out["reopened"] == [] and out["recorded"] == []
        assert _row_by_id(case, nid)["state"] == "done" and _row_by_id(case, "R-9001")["state"] == "open"
        # One row prints; the closed one is not counted as closed with its
        # source, which is open.
        md = _md(case)
        assert md.count("Answer the open parts") == 1 and "— done" not in md
        assert "closed with their source" not in md

    def test_a_dropped_request_closes_with_its_own_note(self, case):
        from core.investigation_tasks import load_tasks, save_tasks
        from core.recommendations import derive_next_steps
        _request(case)
        nid = derive_next_steps(case)["recorded"][0]
        store = load_tasks(case)
        store["tasks"][0]["status"] = "dropped"
        save_tasks(case, store)
        assert derive_next_steps(case)["closed"] == [nid]
        assert _row_by_id(case, nid)["state_note"] == "the request was dropped"

    def test_an_unreadable_ledger_closes_no_unit_step(self, case, monkeypatch):
        from core.recommendations import derive_next_steps
        _units(monkeypatch, EVTX)
        nid = derive_next_steps(case)["recorded"][0]

        def unreadable(*_a, **_k):
            raise OSError("ledger unreadable")
        monkeypatch.setattr("core.coverage_ledger.open_units", unreadable)
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["recorded"] == [] and _row_by_id(case, nid)["state"] == "open"
        assert "**Examine " + EVTX in _md(case)

    def test_a_blocked_unit_keeps_its_step_open_until_a_call_reads_it(self, case):
        """A block records a failed examination: the step is not closed, a
        close by the model is reopened with the ledger's word, and only the
        read the ledger names closes it."""
        from core.recommendations import derive_next_steps
        _ledger(case, {EVTX: {}})
        nid = derive_next_steps(case)["recorded"][0]
        _ledger(case, {EVTX: {"status": "blocked", "note": "the log does not open: bad header"}})
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["recorded"] == [] and _row_by_id(case, nid)["state"] == "open"
        md = _md(case)
        assert "**Examine " + EVTX in md and "closed with their source" not in md
        cg.set_recommendation_state(case, nid, "done", actor="investigation", note="the log could not be opened",
                                    run="model")
        assert derive_next_steps(case)["reopened"] == [nid]
        assert ("reopened at report time: the unit is blocked and was not examined (the log does not open: bad "
                "header); closed earlier by investigation: the log could not be opened") in _md(case)
        _ledger(case, {EVTX: {"status": "probed", "read_by": {"call_id": "7", "tool": "evtx_parse"}}})
        assert derive_next_steps(case)["closed"] == [nid]
        assert _row_by_id(case, nid)["state_note"] == "the unit was read by call 7"
        count = [line for line in _md(case).splitlines() if "*1 investigative step(s)" in line]
        assert len(count) == 1 and "examined" not in count[0] and "Examine " + EVTX not in _md(case)

    def test_a_unit_closes_by_what_the_ledger_says_of_it(self, case):
        from core.recommendations import derive_next_steps
        other = "evidence/corp-ws01/System.evtx"
        _ledger(case, {EVTX: {}, other: {}})
        first, second = derive_next_steps(case)["recorded"]
        # Gone from a ledger that names other units: closed as gone, not as
        # examined. Listed only: a listing reads no content, the step stays.
        app = "evidence/corp-ws01/Application.evtx"
        listed = {"status": "probed", "listed_by": {"call_id": "3", "tool": "tsk_fls"}}
        _ledger(case, {other: listed, app: {}})
        out = derive_next_steps(case)
        assert out["closed"] == [first] and len(out["recorded"]) == 1
        assert _row_by_id(case, first)["state_note"] == "the unit is no longer in the coverage ledger"
        assert _row_by_id(case, second)["state"] == "open" and "**Examine " + other in _md(case)
        # A close by the model over it is reopened with the ledger's word,
        # and only the read the ledger names closes it.
        cg.set_recommendation_state(case, second, "done", actor="investigation", note="seen in the listing",
                                    run="model")
        assert derive_next_steps(case)["reopened"] == [second]
        assert ("reopened at report time: the unit was only listed by call 3; its content was not read; "
                "closed earlier by investigation: seen in the listing") in _md(case)
        _ledger(case, {other: {**listed, "read_by": {"call_id": "8", "tool": "evtx_parse"}}, app: {}})
        assert derive_next_steps(case)["closed"] == [second]
        assert _row_by_id(case, second)["state_note"] == "the unit was read by call 8"
        # A ledger that names no unit is what an unreadable one loads as:
        # nothing closes.
        third = out["recorded"][0]
        _ledger(case, {})
        out = derive_next_steps(case)
        assert out["closed"] == [] and _row_by_id(case, third)["state"] == "open"

    def test_a_listing_closes_a_units_step_only_with_coverage_honesty_off(self, case, monkeypatch):
        """With the switch off any probe counts as examined, as in the
        evidence table; a unit with neither mark closes by its status in
        both settings."""
        from core.recommendations import derive_next_steps
        other = "evidence/corp-ws01/System.evtx"
        monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "0")
        _ledger(case, {EVTX: {}, other: {}})
        first, second = derive_next_steps(case)["recorded"]
        _ledger(case, {EVTX: {"status": "probed", "listed_by": {"call_id": "3", "tool": "tsk_fls"}},
                       other: {"status": "probed"}})
        assert derive_next_steps(case)["closed"] == [first, second]
        assert _row_by_id(case, first)["state_note"] == "the unit was listed by call 3"
        assert _row_by_id(case, second)["state_note"] == "the unit is probed in the coverage ledger"
        monkeypatch.setenv("ATLAS_COVERAGE_HONESTY", "1")
        third = "evidence/corp-ws01/Application.evtx"
        _ledger(case, {third: {}})
        nid = derive_next_steps(case)["recorded"][0]
        _ledger(case, {third: {"status": "probed"}})
        assert derive_next_steps(case)["closed"] == [nid]
        assert _row_by_id(case, nid)["state_note"] == "the unit is probed in the coverage ledger"

    def test_a_person_whose_account_has_a_run_actors_name_is_a_person(self, case, monkeypatch):
        """The run's closes carry a mark only its two writers set; the
        actor's name decides only on a row stored before the mark."""
        from core.recommendations import derive_next_steps
        from tools.claim_tools import update_recommendation
        _units(monkeypatch, EVTX)
        unit = derive_next_steps(case)["recorded"][0]
        assert cg.set_recommendation_state(case, unit, "done", actor="atlas",
                                           note="read on the lab workstation")["success"]
        out = derive_next_steps(case)
        assert out["reopened"] == [] and _row_by_id(case, unit)["state"] == "done"
        md = _md(case)
        assert "done: read on the lab workstation" in md and "closed with their source" not in md
        # The same row without the mark is a close stored before it: the run's.
        g = cg.load_graph(case)
        del g["nodes"][unit]["state_by_run"]
        cg.save_graph(case, g)
        assert "closed with their source" in _md(case)
        assert derive_next_steps(case)["reopened"] == [unit]
        # The model's tool marks its close, so it is reopened while the unit is unread.
        tool = getattr(update_recommendation, "fn", update_recommendation)
        assert tool(unit, "done", case_dir=str(case), note="covered by the timeline export")["success"]
        assert cg.load_graph(case)["nodes"][unit]["state_by_run"] == "model"
        assert derive_next_steps(case)["reopened"] == [unit]

    def test_the_models_close_prints_until_a_pass_has_checked_its_source(self, case, monkeypatch):
        from core import coverage_ledger
        from core.recommendations import derive_next_steps
        _ledger(case, {EVTX: {}})
        unit = derive_next_steps(case)["recorded"][0]
        cg.set_recommendation_state(case, unit, "done", actor="investigation", note="covered by the timeline export",
                                    run="model")
        real = coverage_ledger.open_units

        def unreadable(*_a, **_k):
            raise OSError("ledger unreadable")
        monkeypatch.setattr("core.coverage_ledger.open_units", unreadable)
        out = derive_next_steps(case)
        assert out["reopened"] == [] and out["closed"] == []
        md = _md(case)
        assert "done: covered by the timeline export" in md and "closed with their source" not in md
        # The source ended: the pass marks the close as checked, keeps who
        # closed it and the note, and the report counts it.
        monkeypatch.setattr("core.coverage_ledger.open_units", real)
        _ledger(case, {EVTX: {"status": "probed", "read_by": {"call_id": "9", "tool": "evtx_parse"}}})
        when = _row_by_id(case, unit)["state_changed_at"]
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["reopened"] == []
        row = _row_by_id(case, unit)
        assert (row["state_by_run"], row["state_changed_by"], row["state_note"], row["state_changed_at"]) == (
            "source", "investigation", "covered by the timeline export", when)
        md = _md(case)
        assert "— done" not in md and "*1 investigative step(s)" in md

    def test_a_units_step_is_the_step_of_its_host(self, case, monkeypatch):
        from core.recommendations import derive_next_steps
        (case / ".atlas" / "evidence_links.json").write_text(json.dumps({
            "entries": [{"label": "ws01.corp.example", "path": "evidence/corp-ws01", "kind": "folder"}],
            "hosts": ["CORP-WS01", "CORP-WS03"], "aliases": {"ws01.corp.example": "CORP-WS01"}}), encoding="utf-8")
        other = "evidence/unlinked/System.evtx"
        _units(monkeypatch, EVTX, other)
        first, second = derive_next_steps(case)["recorded"]
        assert _row_by_id(case, first)["hosts"] == ["CORP-WS01"] and _row_by_id(case, second)["hosts"] == []
        assert "**Examine " + EVTX in _md(case, host="corp-ws01", report_scope="host")
        ws03 = _md(case, host="CORP-WS03", report_scope="host")
        assert "**Examine " + EVTX not in ws03 and "**Examine " + other in ws03


class TestDueReads:
    def test_a_due_read_is_a_step_of_its_host_until_a_call_reads_it(self, case, order):
        from core.recommendations import derive_next_steps
        item = order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG, "host": "CORP-WS02"},
                                   "the firewall log of the night")
        nid = derive_next_steps(case)["recorded"][0]
        row = _row_by_id(case, nid)
        assert row["action"] == f"Examine CORP-WS02 {FWLOG}" and row["source"] == "gap"
        assert row["scope"] == "host" and row["hosts"] == ["CORP-WS02"] and row["state"] == "open"
        assert row["rationale"] == f"work item #{item['call_id']} is due at report time: the firewall log of the night"
        assert row["action"] in _md(case, host="CORP-WS02", report_scope="host")
        assert row["action"] not in _md(case, host="CORP-WS03", report_scope="host")
        again = derive_next_steps(case)
        assert again["recorded"] == [] and again["folded"] == [nid] and again["closed"] == []
        _read(order, "strings_read_text", {"file": FWLOG})
        assert derive_next_steps(case)["closed"] == [nid]
        closed = _row_by_id(case, nid)
        assert closed["state"] == "done" and closed["state_note"] == f"the planned read was done by call {item['basis_call_id']}"
        md = _md(case)
        assert row["action"] not in md and "*1 investigative step(s)" in md

    def test_a_failed_planned_read_keeps_its_step_open(self, case, order):
        """A read that failed is not done: its step stays open, as Evidence
        Gaps lists the read as failed, and closes by the call that read the
        target afterwards."""
        from core.recommendations import derive_next_steps
        item = order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG, "host": "CORP-WS02"},
                                   "the firewall log of the night")
        nid = derive_next_steps(case)["recorded"][0]
        _read(order, "strings_read_text", {"file": FWLOG}, ok=False)
        assert item["status"] == "failed"
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["recorded"] == [] and _row_by_id(case, nid)["state"] == "open"
        md = _md(case)
        assert f"Examine CORP-WS02 {FWLOG}" in md and "closed with their source" not in md
        cg.set_recommendation_state(case, nid, "done", actor="investigation", note="the log was read", run="model")
        assert derive_next_steps(case)["reopened"] == [nid]
        assert (f"reopened at report time: the planned read failed (call {item['basis_call_id']}) and its target "
                "was not read since; closed earlier by investigation: the log was read") in _row_by_id(case, nid)["rationale"]
        _read(order, "strings_read_text", {"file": FWLOG})
        assert derive_next_steps(case)["closed"] == [nid]
        assert _row_by_id(case, nid)["state_note"].startswith("the planned read was done by call ")

    def test_a_reopened_rationale_stays_inside_what_the_report_prints(self, case, order):
        """The earlier note is cut at a word to what the render bound leaves
        after the source line, so the printed rationale ends on a whole word."""
        from core.recommendations import derive_next_steps
        order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG}, " ".join(["sessions"] * 30))
        nid = derive_next_steps(case)["recorded"][0]
        cg.set_recommendation_state(case, nid, "done", actor="investigation", note=" ".join(["covered"] * 30),
                                    run="model")
        assert derive_next_steps(case)["reopened"] == [nid]
        rationale = _row_by_id(case, nid)["rationale"]
        assert 380 < len(rationale) <= 400 and rationale.endswith(" covered")
        assert "closed earlier by investigation: covered" in rationale

    def test_a_step_no_work_item_names_closes_as_gone(self, case, order):
        """A step is keyed by its action in the report language: after a
        change of language no item names the old row, which closes as gone
        while the read gets its row in the new language."""
        from core.recommendations import derive_next_steps
        order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG}, "the firewall log")
        nid = derive_next_steps(case)["recorded"][0]
        out = derive_next_steps(case, "de")
        assert out["closed"] == [nid] and len(out["recorded"]) == 1
        assert _row_by_id(case, nid)["state_note"] == "no planned read of this target is in the work order"

    def test_a_due_read_without_a_host_is_an_estate_step(self, case, order):
        from core.recommendations import derive_next_steps
        order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG}, "the firewall log")
        row = _row_by_id(case, derive_next_steps(case)["recorded"][0])
        assert row["action"] == f"Examine {FWLOG}" and row["scope"] == "estate" and row["hosts"] == []

    def test_a_triage_bundle_is_left_to_its_classes(self, case, order):
        from core.recommendations import derive_next_steps
        bundle = order.add_work_item("triage", [], "", {"path": FWLOG}, "classes no call read",
                                     source_ref={"classes": ["firewall_logs"]})
        assert bundle["status"] == "due" and bundle["args_summary"] == FWLOG
        assert derive_next_steps(case)["recorded"] == []

    def test_two_due_reads_of_one_target_share_one_step(self, case, order):
        from core.recommendations import derive_next_steps
        a = order.add_work_item("plan", ["task-0001"], "strings_read_text", {"path": FWLOG}, "the night's sessions")
        b = order.add_work_item("plan", ["task-0002"], "strings_read_text", {"path": FWLOG}, "the upload",
                                extra_key="upload")
        assert a is not b and a["args_summary"] == b["args_summary"]
        _questions(case, {"task-0001": "open", "task-0002": "open"})
        out = derive_next_steps(case)
        assert len(out["recorded"]) == 1
        nid = out["recorded"][0]
        assert "(and 1 more on this target)" in _row_by_id(case, nid)["rationale"]
        # The first item's question closes: the second still owes the read.
        _questions(case, {"task-0001": "answered", "task-0002": "open"})
        out = derive_next_steps(case)
        assert out["closed"] == [] and out["recorded"] == [] and _row_by_id(case, nid)["state"] == "open"
        _questions(case, {"task-0001": "answered", "task-0002": "answered"})
        assert derive_next_steps(case)["closed"] == [nid]
        # Closed by the answers, and the note says that, not a read.
        assert _row_by_id(case, nid)["state_note"] == "the question the planned read served was closed"
        _questions(case, {"task-0001": "answered", "task-0002": "reopened"})
        out = derive_next_steps(case)
        assert out["reopened"] == [nid] and out["recorded"] == [] and _row_by_id(case, nid)["state"] == "open"

    def test_a_log_of_another_case_or_an_order_switched_off_changes_nothing(self, case, order, tmp_path, monkeypatch):
        from core.execution_log import ExecutionLog
        from core.recommendations import derive_next_steps
        order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG}, "the firewall log")
        nid = derive_next_steps(case)["recorded"][0]
        nothing = {"recorded": [], "folded": [], "closed": [], "reopened": []}
        monkeypatch.setenv("ATLAS_WORK_ORDER", "0")
        assert derive_next_steps(case) == nothing
        monkeypatch.delenv("ATLAS_WORK_ORDER")
        (tmp_path / "CASE-B" / "analysis").mkdir(parents=True)
        other = ExecutionLog()
        other.configure("CASE-B", str(tmp_path / "CASE-B" / "analysis" / "CASE-B_trace.json"), save_session=False)
        monkeypatch.setattr("core.execution_log.log", other)
        assert derive_next_steps(case) == nothing and _row_by_id(case, nid)["state"] == "open"

    def test_a_due_read_of_an_open_unit_is_the_units_step(self, case, order, monkeypatch):
        from core.recommendations import derive_next_steps
        _units(monkeypatch, FWLOG)
        monkeypatch.setattr("core.coverage_ledger._is_high_value_name", lambda name: True)
        order.add_work_item("plan", [], "strings_read_text", {"path": FWLOG}, "the firewall log")
        out = derive_next_steps(case)
        assert len(out["recorded"]) == 1
        assert _row_by_id(case, out["recorded"][0])["rationale"] == f"unit {FWLOG} is unexamined at report time"


# ── isolation: the hosts a finding's own artefacts sit on ────────────────

def _seen(call, host, by="call", cited=False):
    return {"call": call, "tool": "tsk_fls", "host": host, "cited": cited, "located": True,
            "first": "", "last": "", "rows": 1, "by": by}


RANSOM = "Files on CORP-WS01 were encrypted by the ransomware."


def _isolate(case, claim, statement=RANSOM, host="CORP-WS01"):
    from core.recommendations import derive_from_finding_text
    derive_from_finding_text(case, claim, statement, host=host)
    rows = [r for r in build_catalog(case)["recommendations"] if r["action"].startswith("Isolate")]
    assert len(rows) == 1
    return rows[0]


class TestPlacedHosts:
    def test_hosts_two_artefacts_are_seen_on_are_isolated_with_the_findings_host(self, case):
        stage = _claim(case, "The tool locker31.exe was staged in the public profile.", host="CORP-WS02")
        _rows(case, stage, [{"type": "file", "value": "locker31.exe", "side": "attacker", "sightings": [
            _seen(21, "CORP-WS02", cited=True), _seen(22, "CORP-WS03"), _seen(23, "corp-ws02", by="row")]}])
        c = _claim(case, RANSOM, host="CORP-WS01")
        _rows(case, c, [{"type": "pattern", "value": "*.locked31", "side": "attacker", "sightings": [
            _seen(11, "CORP-WS01", cited=True), _seen(12, "CORP-WS02"), _seen(13, "CORP-WS03"),
            _seen(14, "CORP-DC01"), _seen(15, "corp-ws02", by="row")]}])
        row = _isolate(case, c)
        assert row["objects"] == ["CORP-WS01", "CORP-WS02", "CORP-WS03"]
        assert row["hosts"] == ["CORP-WS01", "CORP-WS02", "CORP-WS03"] and "CORP-DC01" not in row["action"]
        assert row["rationale"].endswith(
            "; placed by sightings: CORP-WS02 (*.locked31 call 12, locker31.exe call 21; not cited), "
            "CORP-WS03 (*.locked31 call 13, locker31.exe call 22; not cited)")
        for host in ("CORP-WS02", "CORP-WS03"):
            assert "Isolate affected systems" in _md(case, host=host, report_scope="host")
        assert "Isolate affected systems" not in _md(case, host="CORP-DC01", report_scope="host")

    def test_one_value_alone_places_no_host(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01")
        _rows(case, c, [{"type": "pattern", "value": "*.locked31", "side": "attacker", "sightings": [
            _seen(11, "CORP-WS01", cited=True), _seen(12, "CORP-WS02"), _seen(13, "CORP-WS03")]}])
        row = _isolate(case, c)
        assert row["objects"] == ["CORP-WS01"] and row["hosts"] == ["CORP-WS01"]
        assert "placed by sightings" not in row["rationale"]

    def test_a_cited_sighting_places_its_host_alone(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01")
        _rows(case, c, [{"type": "pattern", "value": "*.locked31", "side": "attacker", "sightings": [
            _seen(11, "CORP-WS01", cited=True), _seen(12, "CORP-WS02"), _seen(13, "CORP-WS03", cited=True)]}])
        row = _isolate(case, c)
        assert row["objects"] == ["CORP-WS01", "CORP-WS03"] and row["hosts"] == ["CORP-WS01", "CORP-WS03"]
        assert row["rationale"].endswith("; placed by sightings: CORP-WS03 (*.locked31 call 13; cited)")

    def test_a_fallback_host_a_peer_kind_and_an_old_sighting_place_nothing(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01")
        old = {k: v for k, v in _seen(16, "CORP-WS03", cited=True).items() if k != "by"}
        _rows(case, c, [
            {"type": "pattern", "value": "*.locked31", "side": "attacker",
             "sightings": [_seen(12, "CORP-WS02", by="", cited=True), old]},
            {"type": "domain", "value": "relay31.example.net", "side": "attacker",
             "sightings": [_seen(13, "CORP-WS03", by="row", cited=True)]}])
        assert _isolate(case, c)["objects"] == ["CORP-WS01"]

    def test_a_host_named_in_a_rows_text_is_a_mention(self, case):
        """A cited sighting whose host is a host column places it; one whose
        host is only named in the row's text places nothing on its own."""
        c = _claim(case, "A trojan was found on CORP-WS02.", host="CORP-WS02")
        _rows(case, c, [{"type": "file", "value": "locker31.exe", "side": "attacker", "sightings": [
            _seen(11, "CORP-WS01", by="row", cited=True), _seen(12, "CORP-DC01", by="text", cited=True)]}])
        row = _isolate(case, c, "A trojan was found on CORP-WS02.", host="CORP-WS02")
        assert row["objects"] == ["CORP-WS01", "CORP-WS02"] and "CORP-DC01" not in row["hosts"]
        # With a second artefact placed there, the mention places it too.
        other = _claim(case, "A service was installed for the tool.", host="CORP-DC01")
        _rows(case, other, [{"type": "service", "value": "lockersvc31", "side": "attacker",
                             "sightings": [_seen(31, "CORP-DC01", cited=True)]}])
        from core.recommendations import objects_for
        g = cg.load_graph(case)
        assert objects_for("hosts", g["nodes"][c], frame="incident", graph=g) == ["CORP-WS02", "CORP-DC01", "CORP-WS01"]

    def test_a_read_of_another_host_is_not_a_placement(self, case):
        """What the finding cites on another host places it only through an
        attacker-side artefact seen there: a victim's file does not."""
        c = _claim(case, "A trojan was found on CORP-WS03.", host="CORP-WS03")
        _rows(case, c, [
            {"type": "file", "value": "locker31.exe", "side": "attacker", "sightings": [_seen(11, "CORP-WS03", cited=True)]},
            {"type": "file", "value": "budget31.xlsx", "side": "victim", "sightings": [_seen(12, "CORP-DC01", cited=True)]}])
        row = _isolate(case, c, "A trojan was found on CORP-WS03.", host="CORP-WS03")
        assert row["objects"] == ["CORP-WS03"] and row["hosts"] == ["CORP-WS03"]

    def test_a_claims_own_rows_do_not_back_each_other(self, case):
        """Two attacker-side names of one finding, seen uncited on a host,
        are one judgement and place nothing; so do a file and its hash. The
        second name on another current belief places the host."""
        from core.recommendations import objects_for, placed_hosts
        names = [{"type": "file", "value": "shell31.exe", "side": "attacker", "sightings": [_seen(12, "CORP-WS02")]},
                 {"type": "file", "value": "interp31.exe", "side": "attacker", "sightings": [_seen(13, "CORP-WS02")]},
                 {"type": "hash", "value": "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "side": "attacker",
                  "sightings": [_seen(14, "CORP-WS02")]}]
        c = _claim(case, RANSOM, host="CORP-WS01")
        _rows(case, c, names)
        g = cg.load_graph(case)
        assert placed_hosts(g["nodes"][c], g) == {} and placed_hosts(g["nodes"][c]) == {}
        assert objects_for("hosts", g["nodes"][c], frame="incident", graph=g) == ["CORP-WS01"]
        other = _claim(case, "The interpreter ran the staged script.", host="CORP-WS03")
        _rows(case, c, names[:1])
        _rows(case, other, names[1:2])
        g = cg.load_graph(case)
        assert placed_hosts(g["nodes"][c], g) == {
            "CORP-WS02": {"cited": False, "basis": [("shell31.exe", 12), ("interp31.exe", 13)]}}
        # A belief that is not CONFIRMED or LIKELY backs nothing.
        g["nodes"][other]["confidence"] = "SUSPECTED"
        assert placed_hosts(g["nodes"][c], g) == {}

    def test_a_path_and_its_file_name_are_one_artefact(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01")
        _rows(case, c, [
            {"type": "path", "value": "C:\\Windows\\System32\\svchost.exe", "side": "attacker",
             "sightings": [_seen(12, "CORP-WS02")]},
            {"type": "file", "value": "svchost.exe", "side": "attacker", "sightings": [_seen(13, "CORP-WS02")]}])
        assert _isolate(case, c)["objects"] == ["CORP-WS01"]

    def test_the_rationale_names_at_most_eight_hosts_inside_the_render_bound(self, case):
        from core.recommendations import _placement_note
        c = _claim(case, RANSOM, host="CORP-WS01")
        hosts = [f"CORP-WS{n:02d}" for n in range(2, 14)]
        _rows(case, c, [{"type": "file", "value": "l31.exe", "side": "attacker",
                         "sightings": [_seen(100 + i, h, cited=True) for i, h in enumerate(hosts)]}])
        row = _isolate(case, c)
        assert row["objects"] == ["CORP-WS01", *hosts] and row["hosts"] == ["CORP-WS01", *hosts]
        assert len(row["rationale"]) <= 400 and row["rationale"].endswith(" and 4 more")
        assert row["rationale"].count("; cited)") == 8
        # Less room names fewer hosts and counts the rest: never a cut line.
        g = cg.load_graph(case)
        note = _placement_note(g["nodes"][c], g, 120)
        assert len(note) <= 120 and note.count("; cited)") == 2 and note.endswith(" and 10 more")

    def test_a_hardening_row_names_typed_hosts_only(self, case):
        """The mitigation path takes no placed host: its rows are the same
        with and without sightings."""
        from core.recommendations import objects_for
        c = _claim(case, RANSOM, host="CORP-WS01")
        rows = [{"type": "host", "value": "CORP-WS01", "side": "victim"},
                {"type": "file", "value": "locker31.exe", "side": "attacker"}]
        _rows(case, c, rows)
        g = cg.load_graph(case)
        bare = objects_for("hosts", g["nodes"][c], frame="incident", claim_host=False, graph=g)
        rows[1]["sightings"] = [_seen(13, "CORP-WS03", cited=True)]
        _rows(case, c, rows)
        g = cg.load_graph(case)
        assert objects_for("hosts", g["nodes"][c], frame="incident", claim_host=False, graph=g) == bare == ["CORP-WS01"]
        assert objects_for("hosts", g["nodes"][c], frame="incident", graph=g) == ["CORP-WS01", "CORP-WS03"]
        assert objects_for("preserve", g["nodes"][c], frame="incident", graph=g) == ["CORP-WS01"]
        # The recorded hardening row, by the public path (T1486, a public ATT&CK id).
        from core.recommendations import derive_from_claim
        t = _claim(case, "Files on CORP-WS01 were encrypted for impact (T1486).", host="CORP-WS01", confidence="CONFIRMED")
        _rows(case, t, rows)
        harden = _row_by_id(case, derive_from_claim(case, t)["recorded"][0])
        assert harden["phase"] == "harden" and harden["objects"] == ["CORP-WS01"] and harden["hosts"] == ["CORP-WS01"]
        assert "placed by sightings" not in harden["rationale"]


# ── the class plan: one row per act, built from the case as it stands ────
# Invented fixtures only (CORP-*, jane.doe, 203.0.113.x, example.net, 2031).

TROJAN = "A trojan was found on CORP-FS01."


def _sync(case, language="en"):
    from core.recommendations import sync_class_plan
    return sync_class_plan(case, language)


def _act(case, act, state=None):
    return [r for r in build_catalog(case)["recommendations"]
            if r["act"] == act and (state is None or r["state"] == state)]


class TestClassPlan:
    def test_an_earned_step_hides_the_intake_twin_until_its_ground_goes(self, case):
        from core.ir_playbook import seed_from_intake
        _brief(case, "**Case ID:** case\n**System owner:** victim\n\n## What you already know\nWe suspect ransomware.\n")
        seed_from_intake(case)
        prior = [r for r in build_catalog(case)["recommendations"] if r["action"].startswith("Isolate")]
        assert len(prior) == 1 and prior[0]["source"] == "prior_knowledge"
        total = build_catalog(case)["total"]
        c = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        _sync(case)
        rows = [r for r in build_catalog(case)["recommendations"] if r["action"].startswith("Isolate")]
        assert len(rows) == 1 and rows[0]["source"] == "derived" and rows[0]["objects"] == ["CORP-WS01"]
        # three class steps earned; their three intake twins leave the rows and the counts
        assert build_catalog(case)["total"] == total
        # a person's dismissal of the earned step does not bring the suspicion back
        cg.set_recommendation_state(case, rows[0]["id"], "dismissed", actor="jane.doe", note="already offline")
        _sync(case)
        again = [r for r in build_catalog(case)["recommendations"] if r["action"].startswith("Isolate")]
        assert [r["id"] for r in again] == [rows[0]["id"]]
        cg.set_recommendation_state(case, rows[0]["id"], "open", actor="jane.doe")
        # the finding is revised into one that asserts no class: the plan drops the step
        n = _claim(case, "The files on CORP-WS01 were renamed by the backup job.", host="CORP-WS01", confidence="CONFIRMED")
        assert cg.supersede(case, c, n, reason="the rename was the backup job")["success"]
        rows = {r["id"]: r for r in build_catalog(case)["recommendations"] if r["action"].startswith("Isolate")}
        gone = rows[again[0]["id"]]
        assert gone["state"] == "dismissed" and gone["state_changed_by"] == cg.PLAN_ACTOR
        assert "no current CONFIRMED or LIKELY finding" in gone["state_note"]
        assert rows[prior[0]["id"]]["state"] == "open" and rows[prior[0]["id"]]["source"] == "prior_knowledge"

    def test_two_classes_that_ask_for_one_act_share_its_row(self, case):
        r = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        m = _claim(case, TROJAN, host="CORP-FS01")
        _sync(case)
        rows = _act(case, "isolate")
        assert len(rows) == 1 and rows[0]["objects"] == ["CORP-FS01", "CORP-WS01"] and rows[0]["scope"] == "estate"
        assert {b["id"] for b in rows[0]["basis"]} == {r, m} and rows[0]["hosts"] == ["CORP-FS01", "CORP-WS01"]
        assert "without powering them off" in rows[0]["action"] and "preserve their memory" in rows[0]["action"]
        assert rows[0]["rationale"].startswith("precaution for a suspected ransomware, malware incident, indicated by")
        # the same state again: nothing to do and nothing written
        before = cg.load_graph(case)
        assert _sync(case)["unchanged"] and cg.load_graph(case) == before

    def test_the_merged_acts_are_worded_in_the_report_language(self, case):
        _claim(case, TROJAN, host="CORP-FS01")
        _sync(case, "de")
        assert _act(case, "isolate")[0]["action"].startswith(
            "Betroffene Systeme vom Netz trennen, ohne sie auszuschalten, und ihren Arbeitsspeicher")
        assert _act(case, "block")[0]["action"].startswith("Erkannte Ziele am Perimeter und am Resolver sperren")
        _sync(case, "en")
        assert len(_act(case, "isolate")) == 1 and _act(case, "isolate")[0]["action"].startswith("Isolate affected systems")

    def test_the_block_row_holds_the_cases_block_values_whichever_finding_typed_them(self, case, tmp_path, monkeypatch):
        from core import shared_infrastructure as S
        table = tmp_path / "si.json"
        table.write_text(json.dumps({"built": "2031-02-01T00:00:00Z", "vendors": {}, "popular": {},
                                     "edges": [{"label": "Example CDN", "networks": ["198.51.100.0/24"]}]}))
        monkeypatch.setattr(S, "PATH", table)
        S._load.cache_clear()
        try:
            _brief(case, "**Case ID:** case\n**System owner:** victim\n\n## Hosts\n\n"
                         "| Host | IP | Domain |\n|---|---|---|\n| CORP-MAIL01 | 203.0.113.80 | corp.example |\n")
            e = _claim(case, "Data was exfiltrated to 203.0.113.7 from CORP-FS01.", host="CORP-FS01", confidence="CONFIRMED")
            _rows(case, e, [{"type": "ip", "value": "203.0.113.7", "side": "attacker"}])
            k = _claim(case, "The credentials of jane.doe were phished through login.example.net.", host="CORP-WS01")
            _rows(case, k, [{"type": "domain", "value": "login.example.net", "side": "attacker"}])
            n = _claim(case, "CORP-WS02 resolved sync.example.org every minute.", host="CORP-WS02")
            _rows(case, n, [{"type": "domain", "value": "sync.example.org", "side": "attacker"},
                            {"type": "ip", "value": "203.0.113.80", "side": "attacker"},     # the owner's own server
                            {"type": "ip", "value": "198.51.100.20", "side": "attacker"}])   # a shared edge: hunted
            _sync(case)
            rows = _act(case, "block")
            assert len(rows) == 1 and rows[0]["objects"] == ["203.0.113.7", "login.example.net", "sync.example.org"]
            assert {b["id"] for b in rows[0]["basis"]} == {e, k, n} and rows[0]["scope"] == "network"
            assert rows[0]["rationale"].startswith("precaution for a suspected exfiltration incident, indicated by")
            assert "values typed on" in rows[0]["rationale"]
            assert "egress" not in rows[0]["action"] and "command-and-control" not in rows[0]["action"]
        finally:
            S._load.cache_clear()

    def test_block_values_earn_a_block_row_when_no_block_class_fired(self, case):
        from core.ir_playbook import PRECAUTION_RATIONALE_PREFIXES
        k = _claim(case, "A phishing mail linked to login.example.net.", host="CORP-WS01")
        _rows(case, k, [{"type": "domain", "value": "login.example.net", "side": "attacker"}])
        _sync(case)
        rows = _act(case, "block")
        assert len(rows) == 1 and rows[0]["objects"] == ["login.example.net"] and rows[0]["urgency"] == "now"
        assert rows[0]["rationale"].startswith("precaution for attacker-side destinations")
        assert rows[0]["rationale"].startswith(PRECAUTION_RATIONALE_PREFIXES)
        assert [b["id"] for b in rows[0]["basis"]] == [k]

    def test_persistence_rows_earn_one_remove_step_per_host_set(self, case):
        a = _claim(case, "A service was installed for the implant on CORP-FS01.", host="CORP-FS01", confidence="CONFIRMED")
        _rows(case, a, [{"type": "service", "value": "updsvc31", "side": "attacker"},
                        {"type": "path", "value": "C:\\ProgramData\\upd31\\run.exe", "side": "attacker"},
                        {"type": "service", "value": "Spooler", "side": "victim"},
                        {"type": "file", "value": "run.exe", "side": "attacker"}])
        b = _claim(case, "A scheduled task restarts the implant on CORP-WS01.", host="CORP-WS01")
        _rows(case, b, [{"type": "task", "value": "\\Microsoft\\upd31", "side": "attacker"}])
        _sync(case)
        rows = sorted(_act(case, "eradicate"), key=lambda r: r["hosts"])
        assert [r["hosts"] for r in rows] == [["CORP-FS01"], ["CORP-WS01"]]
        assert rows[0]["objects"] == ["C:\\ProgramData\\upd31\\run.exe", "updsvc31"]
        assert rows[1]["objects"] == ["\\Microsoft\\upd31"] and [x["id"] for x in rows[1]["basis"]] == [b]
        assert rows[0]["action"].startswith("Remove these persistence artefacts from CORP-FS01 and confirm they "
                                            "are absent after any cleanup or rebuild: ")
        assert all(r["phase"] == "eradicate" and r["urgency"] == "soon" and r["scope"] == "host" for r in rows)
        # the same artefact placed on two more hosts is one step for both
        c = _claim(case, "The same service was pushed to two workstations.", host="CORP-WS02")
        _rows(case, c, [{"type": "service", "value": "pushsvc31", "side": "attacker", "sightings": [
            _seen(41, "CORP-WS02", by="row", cited=True), _seen(42, "CORP-WS03", by="row", cited=True)]}])
        _sync(case)
        pushed = [r for r in _act(case, "eradicate") if "pushsvc31" in r["objects"]]
        assert len(pushed) == 1 and pushed[0]["hosts"] == ["CORP-WS02", "CORP-WS03"]
        assert "from CORP-WS02, CORP-WS03 and confirm" in pushed[0]["action"]
        assert len(_act(case, "eradicate")) == 3
        # removed on one host: that step is done, the other host's stays open
        cg.set_recommendation_state(case, rows[0]["id"], "done", actor="jane.doe", note="removed and verified")
        _sync(case)
        assert len(_act(case, "eradicate", "open")) == 2 and len(_act(case, "eradicate", "done")) == 1
        # a host's row follows what is placed on it: the same row, one more artefact
        _rows(case, b, [{"type": "registry", "value": "HKLM\\Software\\upd31", "side": "attacker"}])
        _sync(case)
        ws01 = [r for r in _act(case, "eradicate", "open") if r["hosts"] == ["CORP-WS01"]]
        assert [r["id"] for r in ws01] == [rows[1]["id"]] and len(ws01[0]["objects"]) == 2
        assert len(_act(case, "eradicate")) == 3

    def test_the_preserve_step_names_the_window_of_its_bases_rows(self, case):
        e = _claim(case, "Data was exfiltrated to 203.0.113.7 from CORP-FS01.", host="CORP-FS01", confidence="CONFIRMED")
        _rows(case, e, [{"type": "ip", "value": "203.0.113.7", "side": "attacker",
                         "first_seen": "2031-03-03T10:00:00Z", "last_seen": "2031-03-04T02:10:00Z"}])
        _sync(case)
        row = _act(case, "exfiltration:2")[0]
        assert row["action"] == ("Preserve proxy, firewall and DNS logs covering the suspected window: "
                                 "2031-03-03 10:00:00 to 2031-03-04 02:10:00")

    def test_a_persons_dismissal_holds_and_only_a_new_value_opens_a_row(self, case):
        m = _claim(case, TROJAN, host="CORP-FS01")
        _rows(case, m, [{"type": "ip", "value": "203.0.113.5", "side": "attacker"}])
        _sync(case)
        block, rebuild = _act(case, "block")[0], _act(case, "malware:2")[0]
        for r in (block, rebuild):
            cg.set_recommendation_state(case, r["id"], "dismissed", actor="jane.doe", note="handled by the provider")
        again = _claim(case, "A backdoor was found on CORP-WS01.", host="CORP-WS01")
        _sync(case)
        # the dismissed block holds its value, the dismissed decision its act
        assert [r["id"] for r in _act(case, "block")] == [block["id"]]
        assert [r["id"] for r in _act(case, "malware:2")] == [rebuild["id"]]
        _rows(case, again, [{"type": "domain", "value": "c2.example.net", "side": "attacker"}])
        _sync(case)
        new = _act(case, "block", "open")
        assert len(new) == 1 and new[0]["objects"] == ["c2.example.net"] and new[0]["id"] != block["id"]

    def test_rows_recorded_before_acts_existed_become_one_row_of_their_act(self, case):
        r = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        m = _claim(case, TROJAN, host="CORP-FS01")
        old = [cg.add_recommendation(
            case, action=cg.action_text(verb, [host]), phase="contain", scope="host", urgency="now", basis_ids=[cid],
            source="derived", rationale=f"precaution for a suspected incident, indicated by {cid}", hosts=[host],
            indicators=[host], fingerprint_action=verb)["node_id"]
            for verb, host, cid in (
                ("Isolate affected systems from the network without powering them off", "CORP-WS01", r),
                ("Isolate the affected host and preserve its memory before any shutdown", "CORP-FS01", m))]
        assert old[0] != old[1]
        # a derived row that is no class step is no act's row
        other = cg.add_recommendation(
            case, action="Harden the systems the finding names against T1486: CORP-WS01", phase="harden",
            scope="host", urgency="later", basis_ids=[r], source="derived",
            rationale="MITRE ATT&CK mitigation M1053 for T1486")["node_id"]
        before = cg.load_graph(case)["nodes"][other]
        _sync(case)
        rows = [x for x in build_catalog(case)["recommendations"] if x["action"].startswith("Isolate")]
        assert [x["id"] for x in rows] == [old[0]] and rows[0]["objects"] == ["CORP-FS01", "CORP-WS01"]
        nodes = cg.load_graph(case)["nodes"]
        assert nodes[old[1]]["folded_into"] == old[0] and nodes[old[1]]["state_changed_by"] == cg.PLAN_ACTOR
        assert nodes[other] == before

    def test_no_class_row_without_an_owner_to_advise(self, case):
        _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        _brief(case, "**Case ID:** case\n**System owner:** suspect\n")
        assert "suspect" in _sync(case)["skipped"] and build_catalog(case)["recommendations"] == []
        _brief(case, "**Case ID:** case\n")
        assert "no system owner" in _sync(case)["skipped"] and build_catalog(case)["recommendations"] == []

    def test_a_value_no_step_acts_on_is_asked_about_and_a_covered_one_never(self, case):
        from core.recommendations import coverage_warning, plan_ask
        c = _claim(case, "The intruder created the local account svc-upd31 on CORP-FS01 and beaconed to 203.0.113.5.",
                   host="CORP-FS01", confidence="CONFIRMED")
        _rows(case, c, [{"type": "account", "value": "svc-upd31", "side": "attacker"},
                        {"type": "ip", "value": "203.0.113.5", "side": "attacker"}])
        s = _claim(case, "The intruder may also have used the account tmp-adm31 on CORP-FS01.", host="CORP-FS01",
                   confidence="SUSPECTED")
        _rows(case, s, [{"type": "account", "value": "tmp-adm31", "side": "attacker"}])
        w = coverage_warning(case)      # reads the plan as the beliefs stand: built first
        assert f"{c}: svc-upd31 (account)" in w and "203.0.113.5" not in w and "tmp-adm31" not in w
        assert "restate none" in w and "Findings without a response step" not in w
        block = _act(case, "block")[0]
        ask = plan_ask(case, c)
        assert f"{block['id']} block (203.0.113.5)" in ask and "On no step: svc-upd31 (account)" in ask
        assert f"basis_ids = {c}" in ask and "record nothing" in ask
        assert plan_ask(case, s) == ""
        rid = cg.add_recommendation(case, action="Disable the account svc-upd31 on CORP-FS01", phase="contain",
                                    scope="host", urgency="now", basis_ids=[c], indicators=["svc-upd31"])["node_id"]
        assert coverage_warning(case) == "" and plan_ask(case, c) == ""
        # a person's dismissal of that step still holds the value
        cg.set_recommendation_state(case, rid, "dismissed", actor="jane.doe", note="the account is already gone")
        assert coverage_warning(case) == "" and plan_ask(case, c) == ""

    def test_a_value_the_indicator_list_holds_for_review_is_on_no_step(self, case, monkeypatch):
        from core import ioc_catalog, recommendations
        m = _claim(case, TROJAN, host="CORP-FS01")
        unlocated = {"call": 7, "tool": "strings", "host": "", "cited": False, "located": False,
                     "first": "", "last": "", "rows": 1, "by": ""}
        _rows(case, m, [{"type": "ip", "value": "203.0.113.5", "side": "attacker"},
                        {"type": "ip", "value": "203.0.113.66", "side": "attacker", "sightings": [unlocated]}])
        _sync(case)
        assert _act(case, "block")[0]["objects"] == ["203.0.113.5"]
        # One source: whatever makes the list hold a value back (its
        # location, its side), the plan follows the list.
        real = ioc_catalog.build_catalog

        def held_back(case_dir):
            out = real(case_dir)
            return {**out, "iocs": [i for i in out["iocs"] if i["value"] != "203.0.113.5"]}
        monkeypatch.setattr(ioc_catalog, "build_catalog", held_back)
        recommendations._plan_inputs.cache_clear()
        try:
            _rows(case, m, [{"type": "domain", "value": "c2.example.net", "side": "attacker"}])
            _sync(case)
            assert _act(case, "block")[0]["objects"] == ["c2.example.net"]
        finally:
            recommendations._plan_inputs.cache_clear()

    def test_the_techniques_kept_on_the_claim_decide_without_a_trace(self, case):
        from core.recommendations import _finding_techniques
        stmt = "export.zip is an encrypted (password-protected) archive recovered from the transfer"
        out = cg.upsert_claim_from_finding(case, statement=stmt, confidence="LIKELY", host="CORP-FS01",
                                           finding_call_id=5, techniques=["T1041", "T1005"])
        node = cg.load_graph(case)["nodes"][out["claim_id"]]
        assert node["validated_techniques"] == ["T1005", "T1041"] and _finding_techniques(node) == ["T1005", "T1041"]
        _sync(case)     # the finding is in no trace of this process
        assert not [r for r in build_catalog(case)["recommendations"] if r["act"] in ("isolate", "ransomware:1")]
        # a claim recorded without them keeps the prose reading
        cg.upsert_claim_from_finding(case, statement="backup.zip is an encrypted archive found on the share",
                                     confidence="LIKELY", host="CORP-FS01", finding_call_id=6)
        _sync(case)
        assert len(_act(case, "isolate")) == 1

    def test_a_belief_lowered_in_place_takes_its_step_away_before_an_advisory_reads(self, case):
        from core.recommendations import basis_lost_warning, coverage_warning
        c = _claim(case, RANSOM, host="CORP-WS01")
        _sync(case)
        rid = _act(case, "isolate", "open")[0]["id"]
        g = cg.load_graph(case)
        g["nodes"][c]["confidence"] = "SUSPECTED"       # a merge, a restore or a tier bound: no derivation ran
        cg.save_graph(case, g)
        coverage_warning(case)
        rows = _act(case, "isolate")
        assert [r["id"] for r in rows] == [rid] and rows[0]["state"] == "dismissed"
        assert rows[0]["state_changed_by"] == cg.PLAN_ACTOR
        # the row the plan dismissed is the one it opens again
        g = cg.load_graph(case)
        g["nodes"][c]["confidence"] = "LIKELY"
        cg.save_graph(case, g)
        assert basis_lost_warning(case) == ""
        assert [r["id"] for r in _act(case, "isolate", "open")] == [rid]

    def test_the_plans_actor_is_reserved_and_a_persons_dismissal_is_never_reopened(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01")
        _sync(case)
        rid = _act(case, "isolate")[0]["id"]
        r = cg.set_recommendation_state(case, rid, "dismissed", actor=" Response  Plan ")
        assert not r["success"] and "plan's own actor" in r["error"]
        assert _act(case, "isolate")[0]["state"] == "open"
        cg.set_recommendation_state(case, rid, "dismissed", actor="jane.doe", note="the host is already offline")
        g = cg.load_graph(case)
        g["nodes"][c]["confidence"] = "SUSPECTED"
        cg.save_graph(case, g)
        _sync(case)
        g = cg.load_graph(case)
        g["nodes"][c]["confidence"] = "LIKELY"
        cg.save_graph(case, g)
        _sync(case)
        rows = _act(case, "isolate")
        assert [x["id"] for x in rows] == [rid] and rows[0]["state"] == "dismissed" and rows[0]["state_changed_by"] == "jane.doe"

    def test_a_conclusion_that_restates_its_claim_adds_no_second_row(self, case):
        c = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        n = cg.promote_conclusion(case, c, statement="CORP-WS01 was hit by the ransomware: its files were encrypted.",
                                  confidence="CONFIRMED")
        assert n["success"], n
        _sync(case)
        rows = _act(case, "isolate")
        assert len(rows) == 1 and rows[0]["objects"] == ["CORP-WS01"]
        assert {b["id"] for b in rows[0]["basis"]} == {c, n["node_id"]}
        assert len([r for r in build_catalog(case)["recommendations"] if r["source"] == "derived"]) == 3

    def test_the_estate_advisory_lists_the_plan_and_asks_what_it_lacks(self, case):
        from core.recommendations import report_readiness_advisories
        a = _claim(case, "The ransom note names a payment deadline on CORP-WS01.", host="CORP-WS01", confidence="CONFIRMED")
        _claim(case, "A logon from CORP-WS01 reached CORP-FS01.", host="CORP-FS01", confidence="CONFIRMED")
        msgs = report_readiness_advisories(case, ["CORP-FS01", "CORP-WS01"], 2)
        isolate = _act(case, "isolate")[0]
        assert len(msgs) == 1 and f"{isolate['id']} isolate (CORP-WS01)" in msgs[0]
        assert "host-scoped" in msgs[0] and "Restate none" in msgs[0] and a in [b["id"] for b in isolate["basis"]]
        assert "containment" not in msgs[0] and "credential hygiene" not in msgs[0]

    def test_a_recorded_copy_of_a_plan_step_is_answered_with_its_id(self, case):
        from core.claim_graph import action_text
        r = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        _claim(case, TROJAN, host="CORP-FS01")
        _sync(case)
        iso = _act(case, "isolate")[0]
        total = build_catalog(case)["total"]

        def record(action, objects, hosts=()):
            return cg.add_recommendation(case, action=action, phase="contain", scope="host", urgency="now",
                                         basis_ids=[r], source="recorded", indicators=list(objects), hosts=list(hosts))
        # the row's own text, and its verb with one of its hosts: the plan's row, not extended
        for action, objects in ((iso["action"], iso["objects"]),
                                (action_text(cg.load_graph(case)["nodes"][iso["id"]]["verb"], ["CORP-WS01"]),
                                 ["CORP-WS01"])):
            out = record(action, objects)
            assert out["duplicate"] is True and out["node_id"] == iso["id"] and not out["extended"]
        assert build_catalog(case)["total"] == total and _act(case, "isolate")[0]["objects"] == iso["objects"]
        # done, it still answers a copy; a host the row lacks is a step of its own
        cg.set_recommendation_state(case, iso["id"], "done", actor="jane.doe", note="isolated")
        assert record(iso["action"], ["CORP-WS01"])["node_id"] == iso["id"]
        new = record(iso["action"], ["CORP-WS09"], hosts=["CORP-WS09"])
        assert new["success"] and not new.get("duplicate") and new["node_id"] != iso["id"]

    def test_a_done_decision_holds_for_the_findings_after_it(self, case):
        first = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        _sync(case)
        for row in build_catalog(case)["recommendations"]:
            cg.set_recommendation_state(case, row["id"], "done", actor="jane.doe", note="carried out")
        decisions = {r["act"]: r["id"] for r in build_catalog(case)["recommendations"] if not r["objects"]}
        assert decisions
        second = _claim(case, "Files on CORP-WS02 were encrypted by the ransomware too.", host="CORP-WS02",
                        confidence="CONFIRMED")
        _sync(case)
        rows = build_catalog(case)["recommendations"]
        for act, rid in decisions.items():
            mine = [x for x in rows if x["act"] == act]
            assert [x["id"] for x in mine] == [rid] and mine[0]["state"] == "done"
            assert {b["id"] for b in mine[0]["basis"]} == {first, second}
        # the new host is a new object: its isolation is a step of its own
        assert [x["objects"] for x in rows if x["act"] == "isolate" and x["state"] == "open"] == [["CORP-WS02"]]

    def test_a_preservation_holds_the_window_it_covered(self, case):
        def exfil(text, day):
            c = _claim(case, text, host="CORP-FS01", confidence="CONFIRMED")
            _rows(case, c, [{"type": "ip", "value": f"203.0.113.{day}", "side": "attacker",
                             "first_seen": f"2031-01-0{day}T10:00:00Z", "last_seen": f"2031-01-0{day}T11:00:00Z"}])
        exfil("Data was exfiltrated to 203.0.113.2 from CORP-FS01.", 2)
        _sync(case)
        first = _act(case, "exfiltration:2")[0]
        cg.set_recommendation_state(case, first["id"], "done", actor="jane.doe", note="logs exported")
        exfil("Data was exfiltrated to 203.0.113.3 from CORP-FS01 again.", 3)
        _sync(case)
        # the widened window: one row for the part the done step did not cover
        open_ = _act(case, "exfiltration:2", "open")
        assert len(open_) == 1 and open_[0]["objects"] == ["2031-01-02 11:00:00 to 2031-01-03 11:00:00"]
        assert open_[0]["action"].endswith(": 2031-01-02 11:00:00 to 2031-01-03 11:00:00")
        cg.set_recommendation_state(case, open_[0]["id"], "done", actor="jane.doe", note="logs exported")
        _sync(case)
        assert _act(case, "exfiltration:2", "open") == []
        # a person's dismissal holds the act: a later window opens no row
        exfil("Data was exfiltrated to 203.0.113.4 from CORP-FS01 once more.", 4)
        _sync(case)
        third = _act(case, "exfiltration:2", "open")
        assert [r["objects"] for r in third] == [["2031-01-03 11:00:00 to 2031-01-04 11:00:00"]]
        cg.set_recommendation_state(case, third[0]["id"], "dismissed", actor="jane.doe", note="the SIEM keeps all logs")
        exfil("Data was exfiltrated to 203.0.113.5 from CORP-FS01 at last.", 5)
        _sync(case)
        assert _act(case, "exfiltration:2", "open") == []

    def test_a_regrouped_remove_step_folds_into_the_step_that_holds_it(self, case):
        a = _claim(case, "A service was installed on CORP-WS01.", host="CORP-WS01", confidence="CONFIRMED")
        _rows(case, a, [{"type": "service", "value": "updsvc", "side": "attacker"}])
        b = _claim(case, "A service and a task were installed on CORP-WS02.", host="CORP-WS02", confidence="CONFIRMED")
        _rows(case, b, [{"type": "service", "value": "updsvc", "side": "attacker"},
                        {"type": "task", "value": "\\updtask", "side": "attacker"}])
        _sync(case)
        ws02 = next(r for r in _act(case, "eradicate") if r["hosts"] == ["CORP-WS02"])
        b2 = _claim(case, "A service was installed on CORP-WS02.", host="CORP-WS02", confidence="CONFIRMED")
        _rows(case, b2, [{"type": "service", "value": "updsvc", "side": "attacker"}])
        assert cg.supersede(case, b, "", reason="the task was the vendor's")["success"]
        rows = _act(case, "eradicate")
        assert len(rows) == 1 and rows[0]["hosts"] == ["CORP-WS01", "CORP-WS02"] and rows[0]["objects"] == ["updsvc"]
        node = cg.load_graph(case)["nodes"][ws02["id"]]
        assert node["folded_into"] == rows[0]["id"] and node["state_note"] == f"one step with {rows[0]['id']}"

    def test_the_plans_rows_alone_move_its_digest_and_its_edges_follow_its_bases(self, case):
        r = _claim(case, RANSOM, host="CORP-WS01", confidence="CONFIRMED")
        m = _claim(case, TROJAN, host="CORP-FS01")
        _sync(case)
        # a derived row of another writer is no act's row: the plan stays as it is
        other = cg.add_recommendation(case, action="Ask the mail provider to preserve the mailbox of the sender",
                                      phase="investigate", basis_ids=[r], source="derived")["node_id"]
        assert _sync(case)["unchanged"]
        assert next(x for x in build_catalog(case)["recommendations"] if x["id"] == other)["act"] == ""
        iso = _act(case, "isolate")[0]
        assert cg.supersede(case, m, "", reason="the trojan was a test file")["success"]
        edges = {e["from"] for e in cg.load_graph(case)["edges"]
                 if e.get("to") == iso["id"] and e.get("type") == "derived_from"}
        assert edges == {r} and [b["id"] for b in _act(case, "isolate")[0]["basis"]] == [r]

    def test_a_value_is_held_by_a_step_text_only_as_a_whole_value(self, case):
        from core.recommendations import plan_ask
        c = _claim(case, "The intruder used the account adm on CORP-FS01 and beaconed to 203.0.113.5.",
                   host="CORP-FS01", confidence="CONFIRMED")
        _rows(case, c, [{"type": "account", "value": "adm", "side": "attacker"},
                        {"type": "ip", "value": "203.0.113.5", "side": "attacker"}])
        _sync(case)
        cg.add_recommendation(case, action="Review the members of the administrators group on CORP-FS01",
                              phase="investigate", basis_ids=[c])
        assert "On no step: adm (account)" in plan_ask(case, c)
        cg.add_recommendation(case, action="Disable the account adm.", phase="contain", basis_ids=[c])
        assert plan_ask(case, c) == ""

    def test_no_case_identifiers_in_the_plan_code(self):
        """The plan's tables name acts, row kinds and wording: no host,
        account, address or technique of any case."""
        import inspect
        from core import ir_playbook, recommendations
        src = "\n".join(inspect.getsource(f) for f in (
            recommendations.sync_class_plan, recommendations._wanted_acts, recommendations._open_groups,
            recommendations._apply_plan, recommendations._fill_row, recommendations._value_gaps,
            recommendations.plan_ask, recommendations._span, recommendations._outside, ir_playbook.act_of,
            cg._plan_row_restated))
        assert not _re_case_tokens(src)


def _re_case_tokens(src):
    import re
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\bT\d{4}\b|CORP-|example\.(?:net|org|com)", src)


@pytest.mark.parametrize("environment", [True, False])
def test_an_address_an_environment_range_covers_is_never_a_block_item(case, environment):
    from core.recommendations import derive_from_finding_text
    if environment:
        _brief(case, "**Case ID:** case\n**System owner:** victim\n\n## Environment\n\n"
                     "| Kind | Value | Notes |\n|---|---|---|\n| range | 198.51.100.0/24 | |\n"
                     "| domain | corp.example.com | |\n")
    text = "Data was exfiltrated to 198.51.100.20, files.corp.example.com and 203.0.113.9 from FS01."
    c = _claim(case, text, host="FS01", confidence="CONFIRMED")
    _rows(case, c, [{"type": "ip", "value": "198.51.100.20", "side": "attacker"},
                    {"type": "domain", "value": "files.corp.example.com", "side": "attacker"},
                    {"type": "ip", "value": "203.0.113.9", "side": "attacker"}])
    derive_from_finding_text(case, c, text, host="FS01")
    block = [x for x in build_catalog(case)["recommendations"] if x["act"] == "block"]
    objects = set(block[0]["objects"]) if block else set()
    assert "203.0.113.9" in objects
    own = {"198.51.100.20", "files.corp.example.com"}
    assert not own & objects if environment else own <= objects


class TestStepTextKeepsEveryValue:
    """A step's text is bounded by its object count (action_text), never cut
    by characters; every value of a row is printed whole in the section, the
    ones past "and N more" on a line under the step."""

    _URLS = [f"https://cdn{i}.example.com/assets/download/payload_stage_{i}/loader.bin" for i in range(1, 10)]

    @staticmethod
    def _step(case, rid):
        lines = "\n".join(render_markdown(build_catalog(case), "en")).split("\n")
        at = next(i for i, ln in enumerate(lines) if ln.startswith("- ") and ln.endswith(rid))
        return lines[at:at + 3]

    def test_a_derived_row_prints_eight_whole_values_and_lists_the_ninth_under_it(self, case):
        c = _claim(case, "The loader fetched its stages from nine download URLs.", host="CORP-WS01",
                   confidence="CONFIRMED")
        _rows(case, c, [{"type": "url", "value": u, "side": "attacker"} for u in self._URLS])
        _sync(case)
        row = _act(case, "block")[0]
        assert sorted(row["objects"]) == sorted(self._URLS)
        assert len(row["action"]) > 300 and row["action"].endswith(" and 1 more")
        listed = row["action"][len(row["verb"]) + 2:-len(" and 1 more")].split(", ")
        assert len(listed) == 8 and set(listed) <= set(self._URLS)
        last = sorted(self._URLS)[-1]
        step, sub, why = self._step(case, row["id"])
        assert sub == f"  - Also covers (1): `{last}`"             # literal: the _ stays a _
        assert why.startswith("  - precaution")                     # the sub-line comes first

    def test_a_mitigation_row_keeps_its_suffix_whole(self, case):
        import re
        from core.recommendations import derive_from_claim
        c = _claim(case, "Valid accounts were used for access (T1078) on CORP-DC01.", host="CORP-DC01",
                   confidence="CONFIRMED")
        _rows(case, c, [{"type": "account", "value": f"svc.replication.backup.account{i:02d}", "side": "victim"}
                        for i in range(1, 10)])
        rid = derive_from_claim(case, c)["recorded"][0]
        row = {x["id"]: x for x in build_catalog(case)["recommendations"]}[rid]
        assert len(row["action"]) > 300 and re.search(r" and 1 more \(M\d{4} [^)]+\)$", row["action"])

    def test_a_typed_action_over_300_characters_is_stored_whole(self, case):
        from core.recommendations import action_text
        c = _claim(case, "The loader used nine URLs.", host="CORP-WS01", confidence="CONFIRMED")
        text = action_text("Block", self._URLS)
        r = cg.add_recommendation(case, action=text, phase="contain", source="derived", basis_ids=[c],
                                  indicators=self._URLS, fingerprint_action="Block")
        node = cg.load_graph(case)["nodes"][r["node_id"]]
        assert len(text) > 300 and node["statement"] == text and node["verb"] == "Block"

    def test_a_long_sentence_is_stored_whole_lists_its_other_values_and_folds_with_the_old_cut(self, case):
        c = _claim(case, "The loader used nine URLs.", host="CORP-WS01", confidence="CONFIRMED")
        sentence = ("Review the proxy logs of every workstation for requests to " + ", ".join(self._URLS[:5])
                    + " and record which hosts reached them")
        assert len(sentence) > 300
        old = cg.add_recommendation(case, action=sentence[:300], phase="investigate", basis_ids=[c])
        new = cg.add_recommendation(case, action=sentence, phase="investigate", basis_ids=[c])
        assert new["duplicate"] and new["node_id"] == old["node_id"]      # a resumed case's row folds
        healed = cg.load_graph(case)["nodes"][old["node_id"]]
        assert healed["statement"] == sentence and healed["verb"] == sentence  # and takes the whole text
        fresh = cg.add_recommendation(case, action=sentence + " today", phase="harden", basis_ids=[c],
                                      source="derived", indicators=self._URLS[:6])
        node = cg.load_graph(case)["nodes"][fresh["node_id"]]
        assert node["statement"] == sentence + " today" and node["verb"] == node["statement"]
        step, sub, _ = self._step(case, fresh["node_id"])
        assert sub == f"  - Also covers (1): `{self._URLS[5]}`"

    def test_a_row_whose_text_prints_all_its_values_renders_as_before(self, case):
        c = _claim(case, "encryption ran on CORP-FS01", host="CORP-FS01", confidence="CONFIRMED")
        r = cg.add_recommendation(case, action="Isolate CORP-FS01", phase="contain", urgency="now",
                                  basis_ids=[c], rationale="stop the spread", indicators=["CORP-FS01"])
        step, sub, _ = self._step(case, r["node_id"])
        assert step.startswith("- **Isolate CORP-FS01** (") and sub == "  - stop the spread"

    def test_a_value_inside_a_longer_token_is_not_printed(self):
        from core.recommendations import unprinted_values
        inside = ["10.0.0.5", "example.com", "http://example.com/a", "C:\\Temp"]
        whole = ["10.0.0.50", "sub.example.com", "http://example.com/a/b", "C:\\Temp\\x.exe", "10.0.0.7"]
        row = {"action": "Block: " + ", ".join(whole) + ". Then (203.0.113.9) and \"jane.doe\".",
               "objects": inside + whole + ["203.0.113.9", "jane.doe"]}
        assert unprinted_values(row) == inside

    def test_a_value_in_markdown_or_before_a_closing_mark_is_printed(self):
        from core.recommendations import unprinted_values
        row = {"action": "Block `evil.example.com` and **203.0.113.9** at the proxy. Block bad.example.com! "
                         "Was it jane.doe? Watch 10.0.0.50* and *198.51.100.4*.",
               "objects": ["evil.example.com", "203.0.113.9", "bad.example.com", "jane.doe", "10.0.0.5",
                           "198.51.100.4", "example.com"]}
        assert unprinted_values(row) == ["10.0.0.5", "example.com"]

    def test_the_hosts_a_composed_verb_lists_past_its_bound_are_listed(self, case):
        hosts = [f"CORP-WS{i:02d}" for i in range(1, 11)]
        c = _claim(case, "The same service was pushed to ten workstations.", host="CORP-WS01")
        _rows(case, c, [{"type": "service", "value": "pushsvc31", "side": "attacker", "sightings": [
            _seen(40 + i, h, by="row", cited=True) for i, h in enumerate(hosts)]}])
        _sync(case)
        row = next(r for r in _act(case, "eradicate") if "pushsvc31" in r["objects"])
        assert row["hosts"] == hosts and " and 2 more and confirm" in row["action"]
        _, sub, _ = self._step(case, row["id"])
        assert sub == "  - Also covers (2): `CORP-WS09`, `CORP-WS10`"

    def test_a_sentence_names_no_host_it_does_not_write(self):
        from core.recommendations import unprinted_values
        row = {"action": "Isolate CORP-WS01", "verb": "Isolate CORP-WS01", "source": "recorded",
               "hosts": ["CORP-WS01", "CORP-WS02"], "objects": []}
        assert unprinted_values(row) == []

    def test_a_request_part_is_cut_at_a_word_and_marked(self, case):
        from core.investigation_tasks import reconcile_case_md
        from core.recommendations import derive_next_steps
        part = ("Which accounts logged on to the file server interactively during the night of the "
                "encryption and from which workstation")
        _brief(case, "**Case ID:** X\n\n## Investigation Requests\n- Logons — " + part + ".\n")
        reconcile_case_md(case)
        rid = derive_next_steps(case)["recorded"][0]
        obj = {x["id"]: x for x in build_catalog(case)["recommendations"]}[rid]["objects"]
        cut = [o for o in obj if o.endswith(" ...")]
        assert cut and all(len(o) <= 80 and part.startswith(o[:-4]) and o[-5] != " " for o in cut)

    def test_the_mandatory_escalations_are_stored_as_written(self, case):
        from core.ir_playbook import CLASSES, MANDATORY_CLASSES
        texts = {text for name in MANDATORY_CLASSES for key in ("steps", "subject_steps")
                 for step in CLASSES[name].get(key) or [] for text in step[3].values()}
        assert texts and all(len(t) <= 300 for t in texts)
        for i, text in enumerate(sorted(texts)):
            r = cg.add_recommendation(case, action=text, phase="escalate", source="prior_knowledge",
                                      mandatory=True, rationale=f"pin {i}")
            assert cg.load_graph(case)["nodes"][r["node_id"]]["statement"] == text

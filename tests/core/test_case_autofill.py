"""AI autofill for CASE.md's Evidence Links table and prior-knowledge section."""
from __future__ import annotations

from pathlib import Path

from core.case_autofill import (
    STANDARD_REQUEST,
    ask_llm_about_unsure,
    ask_llm_to_reformat_prior_knowledge,
    build_proposal,
    splice_case_md,
    splice_prior_knowledge,
)

TEMPLATE_MD = """# Case: Demo

**Case ID:** Demo

## Investigation Requests

<!-- Append one bullet per request, for example:
- Determine whether the workstation was compromised.
-->

## What you already know

<!-- Optional. Free text; one bullet per item works well. -->

## Evidence Links

<!-- Optional but recommended -->

| Label | Kind | Path | Notes |
|-------|------|------|-------|
| <HOST> | disk | evidence/<HOST>/<image>.vmdk | <descriptor or E01> |
| <EDR_NAME> | alias | <HOST> | EDR device name for the same host |
| <account> | principal | | compromised account |

<!--
CASE.md is the investigator work inbox.
-->
"""


def _case_with(tmp_path: Path, files: dict[str, bytes], md: str = TEMPLATE_MD) -> Path:
    case = tmp_path / "Demo"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    for rel, data in files.items():
        p = ev / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (case / "CASE.md").write_text(md, encoding="utf-8")
    return case


class FakeClient:
    def __init__(self, content: str):
        self._content = content

    def chat(self, messages, max_tokens=2048, role=None):
        class R:
            pass
        r = R()
        r.content = self._content
        return r


def test_build_proposal_splits_confident_vs_unsure(tmp_path):
    case = _case_with(tmp_path, {
        "HOST1/HOST1.vmdk": b"fake",
        "weird.xyz": b"???",
    })
    proposal = build_proposal(case)
    assert proposal["rows"] == [{
        "path": "evidence/HOST1/HOST1.vmdk", "label": "HOST1", "kind": "disk",
        "notes": "", "class": "disk", "size": 4,
    }]
    assert len(proposal["unsure"]) == 1
    assert proposal["unsure"][0]["path"] == "evidence/weird.xyz"
    assert proposal["unsure"][0]["class"] == "file"
    # Template's placeholder bullets don't count as real requests.
    assert proposal["investigation_requests_empty"] is True


def test_build_proposal_skips_already_linked_paths(tmp_path):
    md = TEMPLATE_MD.replace(
        "| <HOST> | disk | evidence/<HOST>/<image>.vmdk | <descriptor or E01> |",
        "| HOST1 | disk | evidence/HOST1/HOST1.vmdk | already linked |",
    )
    case = _case_with(tmp_path, {"HOST1/HOST1.vmdk": b"fake"}, md=md)
    proposal = build_proposal(case)
    assert proposal["rows"] == []


def test_ask_llm_about_unsure_confident_and_question():
    unsure = [
        {"path": "evidence/a.xyz", "label": "a", "size": 1},
        {"path": "evidence/b.xyz", "label": "b", "size": 2},
    ]
    client = FakeClient(
        '[{"label": "HOST9", "kind": "pcap", "notes": "renamed capture", "question": ""},'
        ' {"label": "b", "kind": "other", "notes": "", "question": "what is this?"}]'
    )
    resolved = ask_llm_about_unsure(unsure, client)
    assert resolved[0]["kind"] == "pcap"
    assert resolved[0]["question"] == ""
    assert resolved[1]["question"] == "what is this?"


def test_ask_llm_about_unsure_empty_input_skips_call():
    assert ask_llm_about_unsure([], client=None) == []


def test_splice_case_md_drops_placeholders_and_adds_rows():
    new_md = splice_case_md(TEMPLATE_MD, [
        {"label": "HOST1", "kind": "disk", "path": "evidence/HOST1/HOST1.vmdk", "notes": ""},
    ])
    assert "<HOST>" not in new_md
    assert "<EDR_NAME>" not in new_md
    assert "| HOST1 | disk | evidence/HOST1/HOST1.vmdk |  |" in new_md


def test_splice_case_md_dedupes_existing_paths():
    md = TEMPLATE_MD.replace(
        "| <HOST> | disk | evidence/<HOST>/<image>.vmdk | <descriptor or E01> |",
        "| HOST1 | disk | evidence/HOST1/HOST1.vmdk | already here |",
    )
    new_md = splice_case_md(md, [
        {"label": "HOST1", "kind": "disk", "path": "evidence/HOST1/HOST1.vmdk", "notes": "dup"},
    ])
    assert new_md.count("evidence/HOST1/HOST1.vmdk") == 1
    assert "already here" in new_md


def test_splice_case_md_adds_standard_request_when_asked():
    new_md = splice_case_md(TEMPLATE_MD, [], add_standard_request=True)
    assert f"- {STANDARD_REQUEST}" in new_md


def test_splice_case_md_raises_without_evidence_links_table():
    stripped = "# Case: Demo\n\n## Investigation Requests\n\n- do it\n"
    try:
        splice_case_md(stripped, [{"label": "x", "kind": "other", "path": "", "notes": ""}])
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_splice_case_md_names_the_unclosed_block_that_hides_the_table():
    """A table under a code block that never closes reads as code, so there
    is nothing to extend: the refusal names the block's line, not a missing
    table. A block left open below the table hides none of it."""
    import pytest
    table = "## Evidence Links\n\n| Label | Kind | Path | Notes |\n|---|---|---|---|\n| CORP-DC01 | disk | evidence/dc01.E01 | |\n"
    row = [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/ws01.E01", "notes": ""}]
    with pytest.raises(ValueError, match=r"line 3 opens a code block that is never closed"):
        splice_case_md("# Case CASE-A\n\n```\npasted line\n\n" + table, row)
    with pytest.raises(ValueError, match=r"has no '## Evidence Links' table"):
        splice_case_md("# Case CASE-A\n\n## Evidence Links\n\nnone yet\n\n## Notes\n\n```\n- pasted\n", row)
    below = splice_case_md("# Case CASE-A\n\n" + table + "\n## Notes\n\n```\n- pasted\n", row)
    assert "| CORP-WS01 | disk | evidence/ws01.E01 |  |\n\n## Notes" in below
    # Commented example rows are no table with the block closed either: the
    # refusal is the missing table, not the block.
    with pytest.raises(ValueError, match=r"has no '## Evidence Links' table"):
        splice_case_md("# Case CASE-A\n\n```\npasted line\n\n## Evidence Links\n\n"
                       "<!-- Example rows:\n| <HOST> | disk | evidence/host.E01 | |\n-->\n", row)


def test_splice_environment_refuses_a_section_no_parser_would_read():
    """A new Environment section lands before the Evidence Links or at the
    end; under a code block or comment that never closes it would be text
    nobody reads, so the rows are refused with the reason."""
    import pytest

    from core.case_autofill import splice_environment
    from core.own_assets import environment_rows
    rows = [{"kind": "range", "value": "10.0.0.0/24", "notes": ""}]
    with pytest.raises(ValueError, match=r"line 3 opens a code block that is never closed"):
        splice_environment("# Case CASE-A\n\n```\npasted line\n\n## Evidence Links\n\n| Label |\n|---|\n", rows)
    with pytest.raises(ValueError, match=r"has a code block or an HTML comment that is never closed"):
        splice_environment("# Case CASE-A\n\n<!-- a note left open\n", rows)
    kept = splice_environment("# Case CASE-A\n\n## Evidence Links\n\n| Label |\n|---|\n\n```\npasted line\n", rows)
    assert [(r["kind"], r["value"]) for r in environment_rows(kept)] == [("range", "10.0.0.0/24")]


def test_splice_environment_writes_only_rows_the_reader_reads_back():
    """Every new row is read back from where it lands, or nothing is
    spliced. A block left open inside a live Environment section keeps the
    heading and hides the rows under it; a row whose own cells stop the
    reader (a placeholder shape, a comment opener, a line separator) is
    refused by its number."""
    import pytest

    from core.case_autofill import splice_environment
    from core.own_assets import environment_rows

    def pairs(text):
        return [(r["kind"], r["value"]) for r in environment_rows(text)]
    rows = [{"kind": "range", "value": "10.0.0.0/24", "notes": ""}]
    head = "# Case CASE-A\n\n## Environment\n\n"
    table = "| Kind | Value | Notes |\n|---|---|---|\n| range | 10.1.0.0/16 | lab |\n"
    links = "\n## Evidence Links\n\n| Label |\n|---|\n"
    for body, why in (("```\npasted\n\n" + table, "line 5 opens a code block that is never closed"),
                      ("```\npasted\n", "line 5 opens a code block that is never closed"),
                      ("<!-- a note left open\n", "has a code block or an HTML comment that is never closed")):
        with pytest.raises(ValueError, match=why + ", so Environment rows added after it would not be read"):
            splice_environment(head + body + links, rows)
    both = [("range", "10.1.0.0/16"), ("range", "10.0.0.0/24")]
    assert pairs(splice_environment(head + "```\npasted\n```\n\n" + table + links, rows)) == both
    assert pairs(splice_environment(head + table + "\n```\npasted\n", rows)) == both
    for bad in ({"kind": "organisation", "value": "Example <EMEA> Corp"}, {"kind": "site", "value": "x <!-- y"},
                {"kind": "site", "value": "HQ", "notes": "see <!-- here"}, {"kind": "site", "value": "a b"}):
        with pytest.raises(ValueError, match=r"Environment row 1 .*would not read the row back as written"):
            splice_environment(head + table + links, [bad])


# ── What you already know ─────────────────────────────────────────────────

INTAKE = ("Note from the requester: the account jane.doe@example.test is "
          "believed compromised, and its Windows logon jdoe may have been used "
          "to attach a removable drive to the host. Find out which removable "
          "drives were attached.")

REWRITE = (
    '{"knowledge": ['
    '"- Compromised account: jane.doe@example.test. Windows user name: jdoe '
    '(Windows account, domain not given).", '
    '"Working theory: a removable drive was attached to the host with the '
    'Windows logon jdoe."], '
    '"requests": ["Find out which removable drives were attached to the host."]}'
)


def _md_with_intake(intake: str) -> str:
    return TEMPLATE_MD.replace(
        "<!-- Optional. Free text; one bullet per item works well. -->\n",
        "<!-- Optional. Free text; one bullet per item works well. -->\n\n" + intake + "\n")


def test_build_proposal_reports_prior_knowledge_without_comments(tmp_path):
    case = _case_with(tmp_path, {}, md=_md_with_intake(INTAKE))
    assert build_proposal(case)["prior_knowledge"] == INTAKE
    case2 = _case_with(tmp_path / "other", {})
    assert build_proposal(case2)["prior_knowledge"] == ""


def test_reformat_prior_knowledge_splits_facts_from_requests():
    out = ask_llm_to_reformat_prior_knowledge(INTAKE, FakeClient(REWRITE))
    assert out["knowledge"][0].startswith("Compromised account: jane.doe@example.test")
    assert out["knowledge"][0] == out["knowledge"][0].lstrip("- ")
    assert out["requests"] == ["Find out which removable drives were attached to the host."]
    assert out["dropped"] == []


def test_reformat_prior_knowledge_names_indicators_the_rewrite_lost():
    out = ask_llm_to_reformat_prior_knowledge(
        INTAKE, FakeClient('{"knowledge": ["a removable drive was used"], "requests": []}'))
    assert out["dropped"] == ["email:jane.doe@example.test"]


def test_a_fenced_block_reaches_the_rewrite_and_its_loss_is_named(tmp_path):
    sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    fenced = f"- We suspect data theft from CORP-WS01.\n\n```\nsha256 {sha}\n```"
    case = _case_with(tmp_path, {}, md=_md_with_intake(fenced))
    prior = build_proposal(case)["prior_knowledge"]
    assert sha in prior
    out = ask_llm_to_reformat_prior_knowledge(
        prior, FakeClient('{"knowledge": ["We suspect data theft from CORP-WS01."], "requests": []}'))
    assert out["dropped"] == [f"sha256:{sha}"]


def test_reformat_prior_knowledge_unusable_reply_is_none():
    assert ask_llm_to_reformat_prior_knowledge(INTAKE, FakeClient("no json here")) is None
    assert ask_llm_to_reformat_prior_knowledge(INTAKE, FakeClient('{"knowledge": []}')) is None
    assert ask_llm_to_reformat_prior_knowledge("", client=None) is None


def test_splice_prior_knowledge_keeps_comments_and_the_rest_of_the_file():
    from core.case_knowledge import section_text
    from core.investigation_tasks import parse_case_requests
    md = _md_with_intake(INTAKE)
    new_md = splice_prior_knowledge(
        md, ["Compromised account: jane.doe@example.test.", "- Windows user: EX\\jdoe"],
        requests=["Find out which removable drives were attached to the host."])
    assert "<!-- Optional. Free text; one bullet per item works well. -->" in new_md
    assert INTAKE not in new_md
    assert section_text(new_md) == (
        "- Compromised account: jane.doe@example.test.\n- Windows user: EX\\jdoe")
    assert parse_case_requests(new_md) == [
        "Find out which removable drives were attached to the host."]
    # Everything outside the two sections is byte-identical.
    tail = new_md[new_md.index("## Evidence Links"):]
    assert tail == md[md.index("## Evidence Links"):]
    assert new_md.startswith(md[:md.index("## Investigation Requests")])


def test_splice_prior_knowledge_does_not_repeat_a_request_already_there():
    md = _md_with_intake(INTAKE).replace(
        "## Investigation Requests\n", "## Investigation Requests\n\n- Find the USB devices.\n")
    new_md = splice_prior_knowledge(md, ["fact"], requests=["find the usb devices.", "Another one."])
    assert new_md.count("USB devices.") + new_md.count("usb devices.") == 1
    assert "- Another one." in new_md


def test_splice_prior_knowledge_raises_without_the_section():
    try:
        splice_prior_knowledge("# Case: Demo\n\n## Evidence Links\n", ["x"])
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_append_requests_creates_the_section_when_missing():
    from core.case_autofill import append_requests
    md = "# Case: Demo\n\n## What you already know\n\n- a fact\n"
    out = append_requests(md, ["Was data taken?"])
    assert out.endswith("## Investigation Requests\n\n- Was data taken?\n")
    assert "- a fact" in out
    assert append_requests(out, ["- was DATA taken?"]) == out


def test_hidden_requests_are_not_an_empty_section(tmp_path):
    """Requests an unclosed block hides are still the analyst's: autofill
    reports the block and adds no standard question on top of them."""
    from core.case_autofill import build_proposal
    case = tmp_path / "case"
    (case / "evidence").mkdir(parents=True)
    (case / "CASE.md").write_text(
        "# Case CASE-A\n\n## What you already know\n\n```\npasted line\n\n"
        "## Investigation Requests\n\n- Which account logged on to CORP-DC01?\n",
        encoding="utf-8")
    proposal = build_proposal(case)
    assert proposal["unclosed_fence"]["line"] == 5
    assert proposal["investigation_requests_empty"] is False


# ── the Environment table: candidates, splice, the shipped template ──────

def _profile(case: Path, name: str, interfaces: list[dict], identity: dict | None = None, **more) -> None:
    folder = case / "analysis" / "baseline"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(__import__("json").dumps({
        "installation": name, "identity": {"computer_name": name.upper(), **(identity or {})},
        "interfaces": interfaces, **more}), encoding="utf-8")


def test_environment_candidates_come_from_the_baseline_and_write_nothing(tmp_path):
    from core.case_autofill import ENVIRONMENT_SECTION
    from core.own_assets import own_assets
    md = TEMPLATE_MD.replace("## Evidence Links", ENVIRONMENT_SECTION.rstrip("\n")
                             + "\n| range | 10.30.0.0/16 | stated |\n| range | 10.0.0.0/2 | typo |\n\n## Evidence Links")
    case = _case_with(tmp_path, {}, md)
    _profile(case, "corp-ws01", [
        {"guid": "{1}", "IPAddress": "10.0.0.7", "SubnetMask": "255.255.255.0"},
        {"guid": "{2}", "EnableDHCP": "1", "DhcpIPAddress": "10.20.0.140", "DhcpSubnetMask": "255.255.0.0",
         "LeaseObtainedTime": "2031-02-26 08:00:00 UTC", "LeaseTerminatesTime": "2031-02-27 08:00:00 UTC"},
        {"guid": "{3}", "IPAddress": "10.9.9.9", "SubnetMask": "255.255.255.255"},
        {"guid": "{4}", "IPAddress": "169.254.3.4", "SubnetMask": "255.255.0.0"},
        {"guid": "{5}", "IPAddress": "10.30.4.5", "SubnetMask": "255.255.255.0"}],
        identity={"domain": "CORP", "domain_sid": "S-1-5-21-1-2-3", "dns_suffix": "corp.example.com"})
    _profile(case, "corp-ws02", [{"guid": "{1}", "IPAddress": "10.0.0.8", "SubnetMask": "255.255.255.0"}],
             identity={"domain": "WORKGROUP", "dns_suffix": "home.example.net"})
    before = (case / "CASE.md").read_bytes()
    assets = own_assets(case)
    p = build_proposal(case)
    assert [(c["kind"], c["value"]) for c in p["environment"]] == [
        ("range", "10.0.0.0/24"), ("range", "10.20.0.0/16"), ("domain", "corp"), ("domain", "corp.example.com")]
    basis = {c["value"]: c["basis"] for c in p["environment"]}
    assert basis["10.0.0.0/24"] == "CORP-WS01 adapter 10.0.0.7, static (and 1 more) (system baseline)"
    assert "DHCP lease 2031-02-26 08:00:00 UTC" in basis["10.20.0.0/16"]
    assert p["environment_note"] == ""
    assert p["environment_unread"] == [{"row": "range | 10.0.0.0/2", "reason": "broader than /8"}]
    assert (case / "CASE.md").read_bytes() == before and own_assets(case) == assets


def test_a_case_without_a_baseline_proposes_no_environment_and_says_when(tmp_path):
    p = build_proposal(_case_with(tmp_path, {}))
    assert p["environment"] == [] and "after the first run's evidence scan" in p["environment_note"]


def test_splice_environment_appends_creates_and_repeats_nothing():
    from core.case_autofill import ENVIRONMENT_SECTION, splice_environment
    from core.own_assets import environment_rows
    rows = [{"kind": "range", "value": "10.0.0.7/24", "notes": "CORP-WS01 adapter 10.0.0.7, static"},
            {"kind": "owner", "value": "Example Corp"}]
    created = splice_environment(TEMPLATE_MD, rows)
    assert ENVIRONMENT_SECTION.rstrip("\n") in created
    assert created.index("## Environment") < created.index("## Evidence Links")
    assert [(r["kind"], r["value"], r["notes"]) for r in environment_rows(created)] == [
        ("range", "10.0.0.0/24", "CORP-WS01 adapter 10.0.0.7, static"), ("organisation", "Example Corp", "")]
    assert splice_environment(created, rows) == created
    more = splice_environment(created, [{"kind": "domain", "value": "Corp.Example.com"}])
    assert [r["value"] for r in environment_rows(more)] == ["10.0.0.0/24", "Example Corp", "corp.example.com"]
    assert more.replace("| domain | corp.example.com |  |\n", "") == created
    # a brief with no Evidence Links gets the section at its end
    assert splice_environment("# Case: X\n", rows[:1]).startswith("# Case: X\n\n## Environment\n")


def test_splice_environment_refuses_a_row_that_would_bind_nothing():
    import pytest
    from core.case_autofill import splice_environment
    for row in ({"kind": "range", "value": "10.0.0.0/2"}, {"kind": "range", "value": "10.0.0.1/33"},
                {"kind": "domain", "value": "a|b"}, {"kind": "site", "value": "head\noffice"},
                {"kind": "colour", "value": "blue"}, {"kind": "domain", "value": "not a name"}):
        with pytest.raises(ValueError, match="Environment row 1"):
            splice_environment(TEMPLATE_MD, [row])


def test_splice_case_md_on_the_shipped_template_extends_its_live_table():
    from core.evidence_links import parse_evidence_links
    md = Path("case-template/CASE.md").read_text(encoding="utf-8")
    out = splice_case_md(md, [{"label": "CORP-WS01", "kind": "disk", "path": "evidence/ws01.E01", "notes": ""}])
    assert "| Label | Kind | Path | Notes |\n|-------|------|------|-------|\n| CORP-WS01 | disk |" in out
    assert [e["label"] for e in parse_evidence_links(out)["entries"]] == ["CORP-WS01"]
    # the commented example rows and everything after the table stay as written
    assert out.replace("| CORP-WS01 | disk | evidence/ws01.E01 |  |\n", "") == md


def test_the_autofill_prompts_are_unchanged():
    import hashlib
    from core import case_autofill as ca
    assert hashlib.sha256(ca._AUTOFILL_SYSTEM_PROMPT.encode()).hexdigest()[:16] == "f3790cbacbc50f52"
    assert hashlib.sha256(ca._PRIOR_KNOWLEDGE_SYSTEM_PROMPT.encode()).hexdigest()[:16] == "7498bd135550e372"


def test_splice_environment_extends_the_section_the_reader_reads():
    from core.case_autofill import splice_environment
    from core.own_assets import environment_rows
    for heading in ("## Environment:", "## Environment (owner)", "## Umgebung"):
        md = (f"# Case: X\n\n{heading}\n\n| Kind | Value | Notes |\n|---|---|---|\n| range | 10.0.0.0/24 | |\n\n"
              "## Evidence Links\n")
        out = splice_environment(md, [{"kind": "domain", "value": "corp.example.com"}])
        assert out.count(heading) == 1 and "## Environment\n" not in out and "below are the" not in out
        assert [(r["kind"], r["value"]) for r in environment_rows(out)] == [
            ("range", "10.0.0.0/24"), ("domain", "corp.example.com")]
        assert out.index("| domain | corp.example.com |") < out.index("## Evidence Links")

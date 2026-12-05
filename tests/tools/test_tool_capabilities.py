"""Tests for the curated tool capability manifest."""


def test_manifest_exposes_core_dair_tools():
    from tools.tool_capabilities import allowed_tool_names, capability_for_tool

    allowed = allowed_tool_names()
    for tool in (
        "reason.plan",
        "vol.psscan",
        "ez.evtxecmd",
        "net.ngrep_search",
        "net.pcap_identity_timeline",
        "strings.stat_file",
        "yara.scan_directory",
        "coverage.coverage_report",
    ):
        assert tool in allowed
        assert capability_for_tool(tool)


def test_unknown_priority_tools_are_annotated_not_removed():
    from tools.tool_capabilities import annotate_directives_with_manifest

    directives = {
        "priority_tools": ["vol.psscan", "vol.fake_plugin"],
        "skip_tools": [],
    }
    out = annotate_directives_with_manifest(directives)

    assert out["priority_tools"] == ["vol.psscan", "vol.fake_plugin"]
    assert out["unknown_priority_tools"] == ["vol.fake_plugin"]
    assert out["priority_tool_capabilities"][0] == {
        "tool": "vol.psscan",
        "capability": "memory_process_network",
    }


def test_prompt_manifest_includes_header_and_substitution_rules():
    from tools.tool_capabilities import format_tool_manifest_for_prompt

    text = format_tool_manifest_for_prompt()
    assert "TOOL CAPABILITY MANIFEST" in text
    assert "network_pcap" in text
    assert "pcap_only" in text
    assert "Use only these tool IDs" in text


def _manifest_in(text: str) -> tuple[dict, list]:
    """The capability lines of a prompt's manifest as {id: [tools]} (marks
    stripped, order kept) and the close-out line's tools. Parsed per line and
    per item, so a name cannot pass as a substring of a longer one."""
    import re
    start = text.index("TOOL CAPABILITY MANIFEST:")
    block = text[start:text.index("Evidence-type substitution rules:", start)]
    assert "..." not in block
    caps, closeout = {}, []
    for line in block.splitlines():
        m = re.match(r"^- (\S+) \| phases=[^|]*\| evidence=[^|]*\| tools=(.*)$", line)
        if m:
            caps[m.group(1)] = [re.sub(r" \([^)]*\)$", "", t.strip()) for t in m.group(2).split(",")]
        elif line.startswith("- Close-out (always available): "):
            closeout = [t.strip() for t in line.split(": ", 1)[1].split(",")]
    return caps, closeout


def _assert_whole_table(text: str) -> None:
    from tools.tool_capabilities import _CAPABILITIES, _CLOSEOUT_TOOLS_ALWAYS
    caps, closeout = _manifest_in(text)
    assert caps == {c["id"]: list(c["tools"]) for c in _CAPABILITIES}
    assert closeout == list(_CLOSEOUT_TOOLS_ALWAYS)


def test_prompt_manifest_lists_every_tool_of_every_capability(monkeypatch):
    """No per-capability cut: every tool of the table is named, in table
    order, the not-installed mark kept on the tools it applies to."""
    import tools.tool_capabilities as tc
    gone = {"misc.densityscout_scan": "program densityscout not found"}
    monkeypatch.setattr(tc, "unavailable_tools", lambda: gone)
    text = tc.format_tool_manifest_for_prompt()
    _assert_whole_table(text)
    assert "misc.densityscout_scan (not installed)" in text
    longest = max(tc._CAPABILITIES, key=lambda c: len(c["tools"]))
    assert len(longest["tools"]) > 8 and longest["tools"][-1] in text


def test_manifest_as_sent_names_the_whole_table(monkeypatch):
    """The manifest inside every prompt that carries it, after the prompt's
    own swaps: the director's (review on and off) and the five reasoning
    roles'."""
    from tools import dair
    from tools import reasoning as r
    for review in ("1", "0"):
        monkeypatch.setenv("ATLAS_DIRECTOR_REVIEW", review)
        _assert_whole_table(dair._dair_sys())
    for system in (r._PLAN_SYS, r._HYPOTHESIZE_SYS, r._HYPOTHESIZE_ABSENCE_SYS, r._EVALUATE_SYS,
                   r._synthesize_sys()):
        _assert_whole_table(system)


def test_a_missing_configuration_is_marked_not_configured(monkeypatch):
    import tools.tool_capabilities as tc
    monkeypatch.setattr(tc, "unavailable_tools", lambda: {
        "enrich.vt_lookup_hash": "no VIRUSTOTAL_API_KEY configured",
        "misc.densityscout_scan": "program densityscout not found"})
    text = tc.format_tool_manifest_for_prompt()
    assert "enrich.vt_lookup_hash (not configured)" in text
    assert "misc.densityscout_scan (not installed)" in text


def test_a_key_probe_marks_its_tools_through_the_probe_path(monkeypatch):
    """A probe carries a fourth element (the operator's route); the mark
    reads the first three, and the look-ups' own reading of the key."""
    import tools.tool_capabilities as tc
    from tools.enrichment import KEY_VARS
    for names in KEY_VARS.values():
        for var in names:
            monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(tc, "missing_binaries", lambda: [])
    monkeypatch.setattr(tc, "missing_modules", lambda: [])
    vt = {"enrich.vt_lookup_hash", "enrich.vt_lookup_ip", "enrich.vt_lookup_domain", "enrich.vt_lookup_url"}
    assert dict(tc.missing_probed())["enrich.vt_lookup_hash"] == "no VIRUSTOTAL_API_KEY configured"
    marks = tc.unavailable_tools()
    assert {t for t, why in marks.items() if why == "no VIRUSTOTAL_API_KEY configured"} == vt
    assert marks["enrich.misp_lookup"] == "no MISP_URL and MISP_API_KEY configured"
    assert "enrich.whois_lookup" not in marks and "enrich.oui_lookup" not in marks
    assert not tc.is_installed("enrich.vt_lookup_hash")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    assert vt.isdisjoint(tc.unavailable_tools()) and tc.is_installed("enrich.vt_lookup_hash")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "  ")
    assert "enrich.vt_lookup_hash" in dict(tc.missing_probed())


def test_a_configuration_a_tool_lacks_is_withheld_by_its_tool_name(monkeypatch):
    import tools.tool_capabilities as tc
    monkeypatch.setattr(tc, "consent_withheld", lambda tools, case_dir: set())
    monkeypatch.setattr(tc, "missing_probed", lambda: [
        ("enrich.vt_lookup_hash", "no VIRUSTOTAL_API_KEY configured"),
        ("images", "no vision model configured"), ("hayabusa", "hayabusa release")])
    assert tc.withheld_tools(None) == {"enrich.vt_lookup_hash", "ns:images"}


def test_every_configuration_probe_names_its_subject():
    """The board and the run-start line read the subject from "no <subject>
    configured"."""
    import re
    from tools.tool_capabilities import AVAILABILITY_PROBES
    routed = {k: spec for k, spec in AVAILABILITY_PROBES.items() if len(spec) > 3}
    assert routed and all(re.fullmatch(r"no \S.* configured", spec[2]) for spec in routed.values())

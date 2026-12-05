"""Disk+tabular cases must reserve schema budget for tsk openers."""
from __future__ import annotations

import pytest


def test_suggested_core_puts_tsk_before_ez_when_disk_and_file():
    from tools.evidence_compat import suggested_core_namespaces

    ns = suggested_core_namespaces({
        "present_classes": ["tabular", "disk", "file"],
    })
    assert "tsk" in ns
    assert "img" in ns
    # Opener priority: tsk before ez (ez is large and used to starve tsk).
    assert ns.index("tsk") < ns.index("ez")
    assert ns.index("img") < ns.index("tsk")


def test_the_general_namespace_leads_and_the_optional_core_trails():
    """The reasoning pair and the general namespace pack first, then the
    evidence's own namespaces, then the optional rest of the core: a small
    budget leaves out the tail, never the namespace the playbook's first
    working calls live in."""
    from tools.evidence_compat import suggested_core_namespaces

    ns = suggested_core_namespaces({"present_classes": ["disk", "tabular"]})
    assert ns[:3] == ("reason", "dair", "misc")
    assert ns.index("img") < ns.index("hash")
    assert ns.index("tsk") < ns.index("hash")
    assert ns.index("table") < ns.index("hash")
    assert set(("misc", "hash", "coverage", "brain")) <= set(ns)


def test_a_list_one_over_the_ceiling_loses_its_tail_not_the_general_namespace(monkeypatch):
    """A learned ceiling one schema under the suggested set refuses the
    last suggested namespace; the general one is loaded."""
    import agent.toolbox as toolbox_mod
    from agent.toolbox import Toolbox
    from tools.evidence_compat import suggested_core_namespaces

    suggested = suggested_core_namespaces({"present_classes": ["disk", "tabular"]})
    probe = Toolbox(loaded=())
    full = probe.schema_count(set(suggested))
    monkeypatch.setattr(toolbox_mod, "MAX_OPENAI_TOOLS", full - 1)
    tb = Toolbox(loaded=suggested)
    assert "misc" in tb.loaded
    assert suggested[-1] not in tb.loaded
    assert tb.schema_count() <= full - 1


def test_pack_with_budget_loads_tsk_for_disk_tabular_profile():
    from agent.toolbox import Toolbox, META_TOOLS, MAX_OPENAI_TOOLS
    from tools.evidence_compat import suggested_core_namespaces

    suggested = suggested_core_namespaces({
        "present_classes": ["tabular", "disk", "file"],
    })
    tb = Toolbox(loaded=())
    packed = []
    for ns in suggested:
        trial = set(packed) | {ns}
        count = len(META_TOOLS) + sum(
            tb.namespace_tool_count(n) for n in trial
        )
        if count > MAX_OPENAI_TOOLS:
            continue
        packed.append(ns)
    assert "tsk" in packed, (
        f"tsk must fit after opener-priority packing; got {packed} "
        f"(budget {MAX_OPENAI_TOOLS})"
    )


def test_unload_frees_budget_for_oversize_namespace(monkeypatch):
    import agent.toolbox as toolbox_mod
    from agent.toolbox import Toolbox

    tb = Toolbox(loaded=("misc", "table"))
    # Cap just above current load so tsk (+21) cannot fit until we unload.
    monkeypatch.setattr(
        toolbox_mod, "MAX_OPENAI_TOOLS", tb.schema_count() + 5,
    )
    refused = tb.load_with_budget(["tsk"]).get("refused") or []
    assert refused and refused[0]["namespace"] == "tsk"
    removed = tb.unload(["misc"])
    assert "misc" in removed
    # Raise budget enough for table + tsk (+ meta) after misc is gone.
    monkeypatch.setattr(toolbox_mod, "MAX_OPENAI_TOOLS", 128)
    result = tb.load_with_budget(["tsk"])
    assert "tsk" in (result.get("newly_loaded") or [])
    assert "tsk" in tb.loaded


# The opening list per evidence format. The cap is pinned so a learned or
# declared ceiling of another test, or the operator's setting, cannot move it.
@pytest.fixture
def cap128(monkeypatch):
    import agent.toolbox as toolbox_mod

    monkeypatch.delenv("ATLAS_AGENT_MAX_OPENAI_TOOLS", raising=False)
    monkeypatch.setattr(toolbox_mod, "MAX_OPENAI_TOOLS", 128)
    monkeypatch.setattr(toolbox_mod, "_LEARNED_CEILING", None)
    monkeypatch.setattr(toolbox_mod, "_DECLARED_CAP", None)
    monkeypatch.setattr(toolbox_mod, "_session_limits", lambda: None)
    return toolbox_mod


def _profile(classes, paths):
    return {"present_classes": list(classes),
            "files": [{"path": p} for p in paths]}


def _opening(profile):
    from agent.toolbox import Toolbox
    from tools.evidence_compat import suggested_core_namespaces

    suggested = suggested_core_namespaces(profile)
    return suggested, Toolbox(loaded=suggested).loaded


@pytest.mark.parametrize("image", ["evidence/CORP-WS01.dd", "evidence/CORP-WS03.vmdk"])
def test_a_non_ewf_image_opens_without_ewf_and_with_the_parsed_table_reader(cap128, image):
    """ewf mounts an Expert Witness container only; a raw or VMDK image opens
    with its image openers, the parser and the reader of the parser's tables."""
    suggested, loaded = _opening(_profile(["disk"], [image]))
    assert "ewf" not in suggested
    assert {"img", "tsk", "ez", "table"} <= set(loaded)


def test_raw_image_with_tabular_evidence_lists_the_reader_ahead_of_the_parser(cap128):
    suggested, loaded = _opening(_profile(
        ["disk", "tabular"], ["evidence/CORP-WS01.dd", "evidence/fw.csv"]))
    assert suggested.index("tsk") < suggested.index("table") < suggested.index("ez")
    assert {"img", "tsk", "table", "ez"} <= set(loaded)


def test_ewf_image_opening_list_keeps_its_openers_and_parser(cap128):
    suggested, loaded = _opening(_profile(["disk"], ["evidence/CORP-WS02.E01"]))
    assert {"img", "tsk", "ewf", "ez"} <= set(loaded)
    assert suggested.index("ewf") < suggested.index("ez")


def test_an_ewf_segment_beside_a_raw_image_suggests_ewf():
    from tools.evidence_compat import suggested_core_namespaces

    ns = suggested_core_namespaces(_profile(
        ["disk"], ["evidence/CORP-WS01.dd", "evidence/CORP-WS02.E01"]))
    assert "ewf" in ns


@pytest.mark.parametrize("profile", [
    None, {}, {"present_classes": ["disk"]},
    {"present_classes": ["disk"], "files": None},
    {"present_classes": ["disk"], "files": ["evidence/CORP-WS01.dd", 7, None]},
    {"present_classes": ["disk"], "files": [{"path": None}, {}]},
    {"present_classes": ["disk"], "derived_samples": "exports/CORP-WS02.E01"},
    {"present_classes": ["disk"], "derived_samples": {"disk": [None, 7, "exports/x.dd"]}},
])
def test_a_profile_without_ewf_file_rows_suggests_no_ewf(profile):
    from tools.evidence_compat import suggested_core_namespaces

    assert "ewf" not in suggested_core_namespaces(profile)


@pytest.mark.parametrize("samples", [
    ["exports/CORP-WS02.E01"],
    # Five samples of a longer set, none of them the first segment.
    [f"exports/CORP-WS02.E{n:02d}" for n in range(2, 7)],
])
def test_an_ewf_set_among_the_derived_disk_samples_suggests_ewf(samples):
    """disk is present through files the run extracted (an archive intake
    whose EWF set sits in exports/), so the derived samples decide too."""
    from tools.evidence_compat import suggested_core_namespaces

    ns = suggested_core_namespaces({
        "present_classes": ["disk", "file"],
        "files": [{"path": "evidence/CORP-WS02.zip"}],
        "derived_samples": {"disk": samples},
    })
    assert "ewf" in ns and ns.index("ewf") < ns.index("ez")


def test_ewf_image_with_tabular_evidence_opens_with_its_openers_and_the_reader(cap128):
    _, loaded = _opening(_profile(
        ["disk", "tabular"], ["evidence/CORP-WS02.E01", "evidence/fw.csv"]))
    assert {"img", "tsk", "ewf", "table"} <= set(loaded)


@pytest.mark.parametrize("classes, path", [
    (["file"], "evidence/CORP-WS01/SYSTEM"),
    (["windows_eventlog"], "evidence/CORP-WS01/Security.evtx"),
])
def test_parser_classes_open_with_the_reader_of_their_tables(cap128, classes, path):
    suggested, loaded = _opening(_profile(classes, [path]))
    assert suggested.index("ez") < suggested.index("table")
    assert {"ez", "table"} <= set(loaded)


def test_memory_and_tabular_pack_ahead_of_the_optional_core(cap128):
    """The memory reader and the table reader both precede the optional core,
    so a cap that holds the two with the leading namespaces loads both."""
    from agent.toolbox import Toolbox

    profile = _profile(["memory", "tabular"], ["evidence/m.mem", "evidence/fw.csv"])
    suggested, _ = _opening(profile)
    last = max(suggested.index("vol"), suggested.index("table"))
    assert last < suggested.index("hash")
    head = suggested[:last + 1]
    need = Toolbox(loaded=()).schema_count(set(head))
    cap128.MAX_OPENAI_TOOLS = need
    loaded = Toolbox(loaded=suggested).loaded
    assert {"vol", "table"} <= set(loaded), (
        f"vol and table fit exactly at a cap of {need}; loaded {sorted(loaded)}")


def test_disk_memory_and_tabular_load_whole_at_a_cap_of_their_list(cap128):
    from agent.toolbox import Toolbox

    profile = _profile(["disk", "memory", "tabular"],
                       ["evidence/CORP-WS01.dd", "evidence/m.mem", "evidence/fw.csv"])
    suggested, _ = _opening(profile)
    cap128.MAX_OPENAI_TOOLS = Toolbox(loaded=()).schema_count(set(suggested))
    loaded = Toolbox(loaded=suggested).loaded
    assert {"vol", "table", "tsk"} <= set(loaded)
    assert set(suggested) <= set(loaded)

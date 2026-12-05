"""A reader whose program says it cannot run on this host
(tools.tool_capabilities.CANNOT_RUN) failed no read of the file: its calls
prove no unreadable leave, by code or by the model; the run learns the
mark from its own trace, and the texts that tell the model which reader to
call, the planner's reading tools, the plan check and the depth band
follow it. Invented fixtures only (CORP-WS01..03, jane.doe, dates in 2031)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

import core.execution_log as elog
import tools.tool_capabilities as TC
from core import evidence_disposition as ED
from core import evidence_leave as L
from tests.core.test_contents_index import case  # noqa: F401
from tests.core.test_evidence_leave import _case, _item  # noqa: F401

SRUM = "Windows/System32/sru/SRUDB.dat"


@pytest.fixture(autouse=True)
def _all_installed(monkeypatch):
    """Every program and module counts as installed: the marks hold only
    what the run's own trace taught."""
    for probe in ("missing_binaries", "missing_modules", "missing_probed"):
        monkeypatch.setattr(TC, probe, lambda: [])


def _call(tool: str, path: str, failure_class: str = "") -> str:
    """A failed call of ``tool`` on ``path``; with ``failure_class`` the
    wrapper's own class, else the executor's (tool_error)."""
    cid = elog.log.record_tool_call(f"<py>:{tool} {path}", False, False, 0, 1,
                                    stderr=f"{tool} cannot run on this host: it refuses this platform; it read "
                                           "nothing, so this says nothing about the input"
                                    if failure_class else "failed")
    if failure_class:
        elog.log.annotate_tool_call(cid, failure_class=failure_class)
    return str(cid)


def test_the_class_is_a_host_fault_and_the_trace_teaches_the_mark(case):  # noqa: F811
    from core.coverage_ledger import _HOST_FAULTS
    assert TC.CANNOT_RUN in _HOST_FAULTS
    assert TC.cannot_run_tools() == {} and TC.is_installed("ez.srumecmd")
    _call("ez_ez_srumecmd", f"evidence/disk/corp-ws01.raw::{SRUM}", TC.CANNOT_RUN)
    assert TC.cannot_run_tools() == {"ez.srumecmd": "it refuses this platform"}
    assert TC.unavailable_tools()["ez.srumecmd"] == "cannot run on this host: it refuses this platform"
    assert not TC.is_installed("ez.srumecmd") and "ez.srumecmd" in TC._not_installed()
    # a refusal for a missing program teaches nothing: one method of a tool can lack while the others work
    cid = elog.log.record_tool_call("<py>:steg_steg_extract x.jpg", False, False, 0, 1,
                                    stderr="[program_missing] outguess is not installed")
    elog.log.annotate_tool_call(cid, failure_class="gate_refusal")
    assert set(TC.cannot_run_tools()) == {"ez.srumecmd"}


def test_two_calls_of_a_reader_the_host_cannot_run_leave_no_class_unreadable_by_code(case, monkeypatch):  # noqa: F811
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    kinds: list = []
    monkeypatch.setattr(L, "check_leave", lambda *a, **k: (kinds.append(a[3]), {"ok": True, "note": ""})[1])
    monkeypatch.setattr(TC, "reader_registry_digest", lambda tools=None: "a")
    for _ in range(2):
        _call("ez_ez_srumecmd", f"{path}::{SRUM}", TC.CANNOT_RUN)
    assert ED._code_unreadable(case, led) == [] and kinds == []
    # the control: two failures of the reader on the file do leave it
    for _ in range(2):
        _call("ez_ez_srumecmd", f"{path}::{SRUM}")
    assert ED._code_unreadable(case, led) and set(kinds) == {"unreadable"}


def test_an_unreadable_leave_is_told_which_readers_run_here_and_why_its_proof_counts_nothing(case, monkeypatch):  # noqa: F811
    led = _case(case, monkeypatch)
    path = _item(led, "corp-ws03.raw")
    item = next(i for i in led["items"].values() if i["path"] == path)
    unit = next(c for c in led["classes"].values() if c["item"] == item["id"])
    proof = [int(_call("ez_ez_srumecmd", f"{path}::{SRUM}", TC.CANNOT_RUN)) for _ in range(2)]
    with patch.object(L, "unit_readers", lambda *a, **k: (["ez.srumecmd", "ese.esedb_export"], True)):
        why = L._unreadable(case, "class", unit, item, proof)
    assert "by readers that take it (ese.esedb_export)" in why and "ez.srumecmd" not in why
    assert "the proof holds 0 (2 cited call(s) are a reader that cannot run on this host" in why
    # every declared reader marked: the text says so and names another way on
    with patch.object(L, "unit_readers", lambda *a, **k: (["ez.srumecmd"], True)):
        why = L._unreadable(case, "class", unit, item, proof)
    assert "none of them can run on this host (ez.srumecmd: not installed or unable to run here)" in why
    assert "read it with a tool that runs here" in why and "unlikely_to_help" in why
    # the proof is judged against every declared reader: two failed reads by
    # a reader count, also once the host cannot run it any more
    failed = [int(_call("ez_ez_srumecmd", f"{path}::{SRUM}")) for _ in range(2)]
    with patch.object(L, "unit_readers", lambda *a, **k: (["ez.srumecmd"], True)):
        assert L._unreadable(case, "class", unit, item, failed) == ""


def test_a_refused_leave_names_only_the_readers_that_run_here(case, monkeypatch):  # noqa: F811
    led = _case(case, monkeypatch)
    ws02 = next(i for i in led["items"].values() if i["path"].endswith("corp-ws02.raw"))
    cls = next(c for c in led["classes"].values() if c["item"] == ws02["id"])
    _call("ez_ez_srumecmd", f"{ws02['path']}::{SRUM}", TC.CANNOT_RUN)
    with patch.object(L, "readers_for", lambda fmt: ["ez.srumecmd", "ese.esedb_export"]):
        r = L.set_disposition(case, cls["id"], "left", "outside_window",
                              "its data is older than the stated start of the incident")
    assert not r["success"] and r["error"].endswith("; read it with ese.esedb_export")


def test_the_planner_drops_a_marked_reader_and_the_plan_check_says_why(case):  # noqa: F811
    from core import question_plan as Q
    before = {t for t, _w in Q.reading_tools()}
    assert {"ez.srumecmd", "ez.pecmd"} <= before
    _call("ez_ez_srumecmd", f"evidence/disk/corp-ws01.raw::{SRUM}", TC.CANNOT_RUN)
    after = {t for t, _w in Q.reading_tools()}
    assert before - after == {"ez.srumecmd"}
    v, why = Q.check_read(str(case), {"tool": "ez.srumecmd", "host": "", "source": SRUM}, after)
    assert v is None and "ez.srumecmd is unavailable in this run (cannot run on this host: it refuses" in why
    assert "not a reading tool" not in why
    v, why = Q.check_read(str(case), {"tool": "misc.write_final_report", "host": "", "source": "x"}, after)
    assert v is None and "is not a reading tool of this run" in why


def test_a_class_no_installed_reader_of_which_is_left_moves_to_hard(case, monkeypatch):  # noqa: F811
    from core.evidence_depth import class_tiers
    led = {"updated_at": "t1",
           "items": {"i1": {"id": "i1", "path": "evidence/disk/corp-ws01.raw", "kind": "image", "host": "CORP-WS01"},
                     "i2": {"id": "i2", "path": "evidence/disk/corp-ws02.raw", "kind": "image", "host": "CORP-WS02"}},
           "classes": {"i1#a": {"id": "i1#a", "item": "i1", "label": "usage database", "files": 1, "tier": "cheap"},
                       "i2#a": {"id": "i2#a", "item": "i2", "label": "usage database", "files": 1, "tier": "cheap"}}}
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["ez.srumecmd"], True))
    assert class_tiers(case, led) == {"i1#a": "cheap", "i2#a": "cheap"}
    # one call on CORP-WS01's item: the mark is the install host's, so the
    # same class on CORP-WS02 is no quick win either
    _call("ez_ez_srumecmd", f"evidence/disk/corp-ws01.raw::{SRUM}", TC.CANNOT_RUN)
    assert class_tiers(case, {**led, "updated_at": "t2"}) == {"i1#a": "hard", "i2#a": "hard"}
    # the move is the run's, as the mark is: a store pass keeps the band on the units
    stored = {**led, "updated_at": "t2s", "classes": {k: dict(v) for k, v in led["classes"].items()}}
    assert class_tiers(case, stored, store=True) == {"i1#a": "hard", "i2#a": "hard"}
    assert {c["tier"] for c in stored["classes"].values()} == {"cheap"}
    # the control: another installed reader of the class remains, both bands stay
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["ez.srumecmd", "ese.esedb_export"], True))
    assert class_tiers(case, {**led, "updated_at": "t3"}) == {"i1#a": "cheap", "i2#a": "cheap"}



def test_the_class_line_names_a_reader_the_host_cannot_run_as_such(case, monkeypatch):  # noqa: F811
    from core import work_order as W
    from core.coverage_ledger import save_ledger
    save_ledger(case, {"items": {"i1": {"id": "i1", "path": "evidence/disk/corp-ws01.raw", "kind": "image",
                                        "host": "CORP-WS01"}},
                       "classes": {"i1#a": {"id": "i1#a", "item": "i1", "label": "usage database", "files": 1,
                                            "tier": "cheap", "state": "pending"}}})
    monkeypatch.setattr(L, "unit_readers", lambda *a, **k: (["ez.srumecmd"], True))
    line = "\n".join(W.class_lines({"classes": W.open_classes(str(case))}))
    assert "reader: ez.srumecmd" in line and "none runs" not in line
    _call("ez_ez_srumecmd", f"evidence/disk/corp-ws01.raw::{SRUM}", TC.CANNOT_RUN)
    line = "\n".join(W.class_lines({"classes": W.open_classes(str(case))}))
    assert "reader: none runs on this host (ez.srumecmd: not installed or unable to run here)" in line
    assert "reader: ez.srumecmd" not in line and "; hard;" in line


CAPA_NO_RULES = ("ERROR    capa: default embedded rules not found! (maybe you          main.py:496\n"
                 "         installed capa as a library?)\n"
                 "ERROR    capa: provide your own rule set via the `-r` option.        main.py:497\n")


def test_capa_without_its_rules_is_the_hosts_fact_and_the_class_gives_the_mark(case, monkeypatch):  # noqa: F811
    import tools.misc as M
    from core import middleware
    from core.coverage_ledger import failed_read_attempt
    sample = case / "exports" / "svc_kit.exe"
    sample.write_bytes(b"MZ" + b"\0" * 62)
    said = {"stdout": "", "stderr": CAPA_NO_RULES, "exit_code": 10}

    def fake_run(cmd, **kw):
        ok = said["exit_code"] == 0
        cid = elog.log.record_tool_call(" ".join(cmd), ok, False, 0, said["exit_code"], stderr=said["stderr"])
        elog.log._entries[-1]["mcp_tool"] = "misc_capa_analyze"
        return {"success": ok, "exit_code": said["exit_code"], "stdout": said["stdout"], "stderr": said["stderr"],
                "_atlas_call_id": cid}
    monkeypatch.setattr(M, "_bin_or_warn", lambda name: "/usr/local/bin/capa")
    monkeypatch.setattr(M, "run", fake_run)
    # the phrase inside another line, and a run that printed a result, are no host fact
    said.update(stderr="WARNING  capa: a note quoting default embedded rules not found! in passing")
    assert "failure_class" not in M.capa_analyze(str(sample))
    said.update(stdout='{"rules": {}}', stderr=CAPA_NO_RULES, exit_code=0)
    assert M.capa_analyze(str(sample))["success"] is True
    assert TC.cannot_run_tools() == {}
    said.update(stdout="", stderr=CAPA_NO_RULES, exit_code=10)
    before = len(elog.log._entries)
    res = M.capa_analyze(str(sample))
    assert res["success"] is False and res["failure_class"] == TC.CANNOT_RUN
    assert "capa cannot run on this host: its rule set is not installed" in res["error"]
    middleware._trace_success_baseline("misc_capa_analyze", 0.1, before, result=res, args={"file_path": str(sample)})
    added = elog.log._entries[before:]
    assert len(added) == 1 and added[0]["failure_class"] == TC.CANNOT_RUN and not failed_read_attempt(added[0])
    assert "misc.capa_analyze" in TC.cannot_run_tools() and not TC.is_installed("misc.capa_analyze")

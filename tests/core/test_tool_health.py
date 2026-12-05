"""The board that makes a missing tool visible instead of silent."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from core import paths, tool_health


@pytest.fixture(autouse=True)
def _the_hosts_install_report_stays_out(monkeypatch):
    """The board reads the installer's report before its own table, so on an
    installed host a test would assert what that host's installer wrote."""
    monkeypatch.setattr(tool_health, "load_install_report", lambda: {})


def test_a_missing_program_is_reported_with_what_should_install_it():
    with patch.dict(tool_health.__dict__):
        with patch("core.paths.tool_program", return_value=None):
            entries = {e["needs"]: e for e in tool_health.probe()["entries"]
                       if e["kind"] == "program"}
    assert entries, "every declared program belongs on the board"
    rip = entries["rip.pl"]
    assert rip["status"] == "missing"
    assert rip["installed_by"] == "install.sh (RegRipper)", \
        "an operator has to be told where it comes from"


def test_the_exporters_name_the_package_that_installs_them():
    """A missing esedbexport or evtexport tells the operator which apt
    package to install, on Ubuntu and with the GIFT PPA."""
    with patch("core.paths.tool_program", return_value=None):
        board = {e["needs"]: e for e in tool_health.probe()["entries"]}
    assert board["esedbexport"]["status"] == "missing"
    assert "libesedb" in board["esedbexport"]["installed_by"]
    assert "libevt" in board["evtexport"]["installed_by"]


def test_a_fallback_program_counts_as_available_not_missing():
    """bin.r2_summary prefers rizin and falls back to radare2."""
    def only_r2(name, *rest):
        return "/usr/bin/r2" if name == "r2" else None

    with patch("core.paths.tool_program", side_effect=only_r2):
        board = {e["needs"]: e for e in tool_health.probe()["entries"]}
    entry = board["rz-bin or r2"]
    assert entry["status"] == "alternative"
    assert "r2" in entry["detail"]


def test_the_install_report_round_trips(tmp_path):
    target = tmp_path / "install_report.json"
    with patch("core.paths.tool_program",
               side_effect=lambda n, *a: "/usr/bin/x" if n == "strings" else None):
        tool_health.write_install_report(target)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["programs"]["strings"]["resolved"] == "/usr/bin/x"
    assert data["installed"] >= 1 and data["total"] > data["installed"]
    assert data["programs"]["rip.pl"]["note"], "a missing program says why"


def test_problems_lists_only_what_an_operator_can_act_on():
    with patch("core.paths.tool_program", return_value=None):
        problems = tool_health.problems()
    assert problems
    assert all(p["status"] in ("missing", "retired") for p in problems)


def test_the_dashboard_endpoint_is_wired():
    """Config → Tool health reads this route; a rename must fail here, not in
    the UI. Asserted against the route table rather than the source text, so
    moving the handler between modules does not read as a break."""
    import pathlib

    from dashboard.app import GET_ROUTES
    assert callable(GET_ROUTES.get("config/tools"))

    page = pathlib.Path("dashboard/config.html").read_text(encoding="utf-8")
    assert 'data-tab="tools"' in page and 'id="panel-tools"' in page
    assert "config/tools" in page


def test_a_pip_installed_python_program_is_found_and_runnable(tmp_path, monkeypatch):
    """pyhindsight installs hindsight.py mode 0644 into the venv's bin.

    Requiring the execute bit reported an installed program as missing;
    exec'ing it directly would fail with Permission denied. Both are wrong.
    """
    import core.paths as paths

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    script = fake_bin / "hindsight.py"
    script.write_text("print('hi')\n", encoding="utf-8")
    script.chmod(0o644)

    monkeypatch.setattr(paths, "_tool_dirs", lambda: (str(fake_bin),))
    monkeypatch.setattr("shutil.which", lambda _n: None)

    resolved = paths.tool_program("hindsight.py")
    assert resolved == str(script), "an installed program must not read as missing"
    argv = paths.program_argv(resolved)
    assert len(argv) == 2 and argv[0].endswith("python") or "python" in argv[0]
    assert argv[1] == str(script)

    # An executable program is run directly, without an interpreter prefix.
    binary = fake_bin / "chainsaw"
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    assert paths.program_argv(str(binary)) == [str(binary)]


def test_an_executable_python_module_without_an_interpreter_line_still_runs(tmp_path):
    """A package module copied as a file keeps mode 0755 but has no #! line:
    exec'ing it fails with "Exec format error". It runs through the
    interpreter instead, while a script with a #! line is exec'd directly."""
    import subprocess
    import sys

    import core.paths as paths

    module = tmp_path / "INDXParse.py"
    module.write_text("#    This file is part of a package.\nprint('ran')\n", encoding="utf-8")
    module.chmod(0o755)
    argv = paths.program_argv(str(module))
    assert argv == [sys.executable, str(module)]
    assert subprocess.run(argv, capture_output=True, text=True).stdout == "ran\n"

    script = tmp_path / "pdfid.py"
    script.write_text("#!/usr/bin/env python3\nprint('ran')\n", encoding="utf-8")
    script.chmod(0o755)
    assert paths.program_argv(str(script)) == [str(script)]


def test_only_a_python_file_is_routed_through_the_interpreter(tmp_path):
    """A compiled program has no #! line either; it is exec'd as it is."""
    import core.paths as paths

    binary = tmp_path / "bulk_extractor"
    binary.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    binary.chmod(0o755)
    assert paths.program_argv(str(binary)) == [str(binary)]


def test_an_unreadable_python_file_is_exec_d_and_left_to_the_executor(tmp_path):
    """No worse than before: when the first bytes cannot be read, the program
    runs as it is and the executor reports what happens."""
    import os

    import pytest

    import core.paths as paths

    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    script = tmp_path / "INDXParse.py"
    script.write_text("# a package module\n", encoding="utf-8")
    script.chmod(0o111)
    try:
        assert paths.program_argv(str(script)) == [str(script)]
    finally:
        script.chmod(0o755)


def test_an_unreadable_directory_under_cases_does_not_break_the_scan(tmp_path, monkeypatch):
    """Every ext4 cases volume has a root-owned lost+found.

    Nine tests and the dashboard's brain review died on it with
    PermissionError: a ground-truth scan is best-effort by contract.
    """
    import core.brain.answer_key as ak

    cases = tmp_path / "cases"
    (cases / "CASE-01").mkdir(parents=True)
    blocked = cases / "lost+found"
    blocked.mkdir()
    blocked.chmod(0o000)
    monkeypatch.setattr(ak, "_cases_root", lambda: cases)
    try:
        assert ak.secrets_for_case_id("CASE-01") == []
        assert ak._find_ground_truth(blocked) is None
    finally:
        blocked.chmod(0o755)


def test_an_optional_program_is_not_reported_as_a_fault():
    """"missing" should mean "the operator can fix this". Detect It Easy has
    no Debian package and zeek sits behind an install flag: counting them as
    faults made a healthy install report four problems it did not have."""
    from unittest.mock import patch

    with patch("core.paths.tool_program", return_value=None):
        board = {e["needs"]: e for e in tool_health.probe()["entries"]}
        actionable = {p["needs"] for p in tool_health.problems()}

    assert board["die or diec"]["status"] == "optional"
    assert board["zeek"]["status"] == "optional"
    assert "--with-network-tools" in board["zeek"]["detail"]
    assert "die or diec" not in actionable and "zeek" not in actionable
    # A program that should be there is still a fault.
    assert board["rip.pl"]["status"] == "missing"
    assert "rip.pl" in actionable


def test_an_optional_program_says_how_to_install_it():
    """"Optional" must not mean "you are on your own": the board is where an
    operator finds out what to run."""
    from unittest.mock import patch

    with patch("core.paths.tool_program", return_value=None):
        entry = {e["needs"]: e for e in tool_health.probe()["entries"]}["die or diec"]

    assert entry["status"] == "optional"
    assert "install.sh" in entry["detail"], "name the command that installs it"
    assert "DIE-engine/releases" in entry["detail"], "and the manual route"
    assert "pe_scanner" in entry["detail"], "and what covers the gap meanwhile"
    assert tool_health.SOURCES["die"].startswith("install.sh"), \
        "there is an installer step for it now"


def test_a_program_installed_under_opt_is_found_and_runnable(tmp_path, monkeypatch):
    """zeek installs to /opt/zeek/bin and puts nothing on PATH.

    The board called it missing on a machine that had it, and
    net.zeek_analyze — which runs the bare name — would have failed the same
    way. Resolution and execution have to agree about where programs live.
    """
    import glob
    import os

    import core.paths as paths

    opt = tmp_path / "opt" / "zeek" / "bin"
    opt.mkdir(parents=True)
    program = opt / "zeek"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)

    monkeypatch.setattr(glob, "glob", lambda pat: [str(opt)] if pat == "/opt/*/bin" else [])
    monkeypatch.setattr("shutil.which", lambda _n: None)
    assert paths.tool_program("zeek") == str(program)

    # And the same directory reaches PATH, so a bare-name call can run it.
    monkeypatch.setenv("PATH", "/usr/bin")
    paths.ensure_venv_on_path()
    assert str(opt) in os.environ["PATH"].split(os.pathsep)


# ── a Python program that resolves and cannot start ──────────────────────────

_ABSENT = "atlas_probe_absent_module"
_FAULT = f"its Python module {_ABSENT} is not installed"


def _program(directory, name, body, head=None):
    """A synthetic program: a ``.py`` name is a plain 0644 file (run through
    the interpreter), any other name pip's sh trampoline, 0755."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    if head is None:
        head = "" if name.endswith(".py") else f"#!/bin/sh\n'''exec' \"{sys.executable}\" \"$0\" \"$@\"\n' '''\n"
    path.write_text(head + body, encoding="utf-8")
    path.chmod(0o644 if name.endswith(".py") else 0o755)
    return str(path)


@pytest.fixture
def spawned(monkeypatch):
    """The real start probe (the suite replaces it, tests/conftest.py) on an
    empty memo, local mode, with every spawn recorded."""
    calls: list[dict] = []
    real_run = subprocess.run

    def spy(argv, **kwargs):
        calls.append({"argv": list(argv), **kwargs})
        return real_run(argv, **kwargs)

    monkeypatch.setattr(paths, "program_fault", paths._program_fault)
    monkeypatch.setattr(subprocess, "run", spy)
    monkeypatch.delenv("ATLAS_REMOTE_SIFT", raising=False)
    paths._start_fault.cache_clear()
    yield calls
    paths._start_fault.cache_clear()


def test_the_suite_starts_no_host_program(tmp_path):
    """Outside the probe's own tests the name every reader calls is the
    suite's stand-in, also for a program that would fault."""
    assert paths.program_fault is not paths._program_fault
    assert paths.program_fault(_program(tmp_path, "tool.py", f"import {_ABSENT}\n")) == ""
    assert paths._start_fault.cache_info().currsize == 0


def test_a_python_program_that_dies_on_an_import_names_the_module(tmp_path, spawned):
    assert paths.program_fault(_program(tmp_path, "tool.py", f"import {_ABSENT}\n")) == _FAULT
    assert len(spawned) == 1 and spawned[0]["argv"][-1] == "--help"


def test_a_pip_trampoline_program_that_dies_on_an_import_is_a_fault(tmp_path, spawned):
    assert paths.program_fault(_program(tmp_path, "tool", f"import {_ABSENT}\n")) == _FAULT


def test_a_program_that_starts_has_no_fault(tmp_path, spawned):
    body = "import argparse\nargparse.ArgumentParser().parse_args()\n"
    assert paths.program_fault(_program(tmp_path, "tool.py", body)) == ""
    assert paths.program_fault(_program(tmp_path, "tool", body)) == ""
    assert len(spawned) == 2


def test_an_import_error_the_program_survives_is_no_fault(tmp_path, spawned):
    """The verdict needs the failed exit: a program that logs the line for
    an optional module and goes on works."""
    body = f"import sys\nprint(\"ModuleNotFoundError: No module named '{_ABSENT}'\", file=sys.stderr)\n"
    assert paths.program_fault(_program(tmp_path, "tool.py", body)) == ""
    assert len(spawned) == 1


def test_the_start_reads_no_input_and_leaves_nothing_behind(tmp_path, spawned, monkeypatch):
    """A program that takes --help for a file name and waits on stdin gets
    an empty stdin and a directory of its own that is removed."""
    here = tmp_path / "cwd"
    here.mkdir()
    monkeypatch.chdir(here)
    body = "import sys\nopen(sys.argv[1], \"w\").write(\"x\" + sys.stdin.read())\n"
    assert paths.program_fault(_program(tmp_path / "bin", "tool.py", body)) == ""
    assert list(here.iterdir()) == []
    call = spawned[0]
    assert call["stdin"] is subprocess.DEVNULL
    assert call["cwd"] != str(here) and not os.path.exists(call["cwd"])


def test_the_start_finds_the_interpreter_a_tool_call_would(tmp_path, spawned, monkeypatch):
    """An env-line program is started under the PATH tool calls run under,
    not the reader's: a reader whose PATH holds only a python3 that cannot
    import anything still sees a program that starts in a tool call."""
    fake = tmp_path / "reader-bin"
    fake.mkdir()
    (fake / "python3").write_text(
        f"#!/bin/sh\necho \"ModuleNotFoundError: No module named '{_ABSENT}'\" >&2\nexit 1\n")
    (fake / "python3").chmod(0o755)
    monkeypatch.setenv("PATH", str(fake))
    tool = _program(tmp_path / "bin", "tool", "import json\n", head="#!/usr/bin/env python3\n")
    assert paths.program_fault(tool) == ""
    assert spawned[0]["env"]["PATH"] == paths.venv_path() and os.environ["PATH"] == str(fake)
    # Control: under the reader's PATH the same program reads as a fault.
    paths._start_fault.cache_clear()
    monkeypatch.setattr(paths, "venv_path", lambda: str(fake))
    assert paths.program_fault(tool) == _FAULT


def test_a_program_that_outlives_the_deadline_counts_as_starting(tmp_path, spawned, monkeypatch):
    monkeypatch.setattr(paths, "_START_PROBE_SECONDS", 0.5)
    began = time.monotonic()
    assert paths.program_fault(_program(tmp_path, "tool.py", "import time\ntime.sleep(60)\n")) == ""
    assert len(spawned) == 1 and time.monotonic() - began < 30


def test_only_a_local_python_program_is_started(tmp_path, spawned, monkeypatch):
    shell = _program(tmp_path, "shelltool", "exit 1\n", head="#!/bin/sh\n")
    compiled = tmp_path / "compiled"
    compiled.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 64 + b"\npython\n")
    compiled.chmod(0o755)
    for path in (shell, str(compiled), str(tmp_path / "absent.py"), ""):
        assert paths.program_fault(path) == ""
    # Remote mode: the program runs on the remote host.
    monkeypatch.setenv("ATLAS_REMOTE_SIFT", "analyst@sift.example.com")
    assert paths.program_fault(_program(tmp_path, "tool.py", f"import {_ABSENT}\n")) == ""
    assert spawned == []


def test_a_program_is_started_once_per_state(tmp_path, spawned, monkeypatch):
    """Asked again only when the program file or the package directory
    changed: a reinstall, or a pip install while the process runs."""
    site = tmp_path / "site-packages"
    site.mkdir()
    monkeypatch.setattr(paths, "_site_dir", lambda: str(site))
    tool = _program(tmp_path, "tool.py", f"import {_ABSENT}\n")
    assert paths.program_fault(tool) == _FAULT
    assert paths.program_fault(tool) == _FAULT
    assert len(spawned) == 1
    os.utime(tool, ns=(1, 1))
    assert paths.program_fault(tool) == _FAULT
    assert len(spawned) == 2
    os.utime(site, ns=(1, 1))
    assert paths.program_fault(tool) == _FAULT
    assert len(spawned) == 3
    assert paths.program_fault(tool) == _FAULT
    assert len(spawned) == 3


def test_two_threads_asking_at_once_start_the_program_once(tmp_path, spawned):
    tool = _program(tmp_path, "tool.py", f"import time\ntime.sleep(0.4)\nimport {_ABSENT}\n")
    gate = threading.Barrier(2)
    answers: list[str] = []

    def ask():
        gate.wait(timeout=10)
        answers.append(paths.program_fault(tool))

    threads = [threading.Thread(target=ask) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert answers == [_FAULT, _FAULT]
    assert len(spawned) == 1


def _only(programs):
    """tool_program for a host that holds exactly ``programs`` (name -> path)."""
    return lambda name, *rest: programs.get(name)


def test_a_program_that_cannot_start_is_on_the_board_as_missing(tmp_path, spawned):
    tool = _program(tmp_path, "hindsight.py", f"import {_ABSENT}\n")
    with patch("core.paths.tool_program", side_effect=_only({"hindsight.py": tool})):
        board = {e["needs"]: e for e in tool_health.probe()["entries"]}
        listed = [e["needs"] for e in tool_health.problems()]
    entry = board["hindsight.py or hindsight"]
    assert entry["status"] == "missing"
    assert entry["detail"] == f"hindsight.py at {tool} cannot run: {_FAULT}"
    assert entry["installed_by"] == tool_health.SOURCES["hindsight.py"], \
        "the entry is only actionable with what installs the program"
    assert "hindsight.py or hindsight" in listed


def test_the_install_report_does_not_count_a_program_that_cannot_start(tmp_path, spawned):
    tool = _program(tmp_path, "hindsight.py", f"import {_ABSENT}\n")
    target = tmp_path / "install_report.json"
    with patch("core.paths.tool_program",
               side_effect=_only({"hindsight.py": tool, "strings": "/usr/bin/x"})):
        tool_health.write_install_report(target)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["programs"]["hindsight.py"] == {
        "resolved": tool, "source": tool_health.SOURCES["hindsight.py"], "note": f"cannot run: {_FAULT}"}
    assert data["programs"]["strings"]["note"] == "installed"
    assert data["installed"] == 1


def test_the_mark_and_the_wrapper_judge_the_same_program(tmp_path, spawned):
    """Of two names a wrapper accepts it runs the first that resolves, so
    that one decides: faulting, the tool is missing though the second name
    would start; absent, the second name is the alternative."""
    import tools.misc as misc
    import tools.tool_capabilities as tc

    first = _program(tmp_path, "pdfid.py", f"import {_ABSENT}\n")
    second = _program(tmp_path, "pdfid", "import argparse\nargparse.ArgumentParser().parse_args()\n")
    host = _only({"pdfid.py": first, "pdfid": second})
    run = MagicMock(return_value={"success": True})
    with patch("core.paths.tool_program", side_effect=host), \
            patch.object(misc, "tool_program", side_effect=host), patch.object(misc, "run", run):
        entry = {e["needs"]: e for e in tool_health.probe()["entries"]}["pdfid.py or pdfid"]
        missing = tc.missing_binaries()
        misc.pdfid_scan("/x/doc.pdf")
    assert entry["status"] == "missing" and entry["detail"].startswith(f"pdfid.py at {first} cannot run")
    assert ("misc.pdfid_scan", "pdfid.py or pdfid") in missing
    assert run.call_args[0][0] == [sys.executable, first, "/x/doc.pdf"]

    with patch("core.paths.tool_program", side_effect=_only({"pdfid": second})):
        entry = {e["needs"]: e for e in tool_health.probe()["entries"]}["pdfid.py or pdfid"]
        missing = tc.missing_binaries()
    assert entry["status"] == "alternative" and entry["detail"] == f"pdfid at {second}"
    assert "misc.pdfid_scan" not in [ns for ns, _b in missing]


_SENTINEL = "SENTINEL-KEY-0123456789abcdef"


def _keys(monkeypatch, value):
    from tools.enrichment import KEY_VARS
    for names in KEY_VARS.values():
        for var in names:
            if value is None:
                monkeypatch.delenv(var, raising=False)
            else:
                monkeypatch.setenv(var, value)


def test_each_key_is_one_optional_row_naming_the_tools_it_serves(monkeypatch):
    _keys(monkeypatch, None)
    rows = {e["needs"]: e for e in tool_health.probe()["entries"] if e["kind"] == "config"}
    assert set(rows) == {"VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "URLSCAN_API_KEY",
                         "MISP_URL and MISP_API_KEY"}
    vt = rows["VIRUSTOTAL_API_KEY"]
    assert vt == {"kind": "config", "needs": "VIRUSTOTAL_API_KEY", "status": "optional",
                  "used_by": "enrich.vt_lookup_domain, enrich.vt_lookup_hash, enrich.vt_lookup_ip, "
                             "enrich.vt_lookup_url",
                  "detail": "no VIRUSTOTAL_API_KEY configured",
                  "installed_by": ".env or Settings -> Enrichment keys"}
    assert not [e for e in tool_health.problems() if e["kind"] == "config"]


def test_a_missing_key_does_not_move_health(monkeypatch):
    _keys(monkeypatch, None)
    unset = tool_health.probe()
    _keys(monkeypatch, _SENTINEL)
    keyed = tool_health.probe()
    assert keyed["healthy"] == unset["healthy"]
    assert ([e["needs"] for e in keyed["entries"] if e["status"] == "missing"]
            == [e["needs"] for e in unset["entries"] if e["status"] == "missing"])


def test_the_vision_probe_stays_a_fault(monkeypatch):
    monkeypatch.setattr("tools.images._configured", lambda: None)
    row = next(e for e in tool_health.probe()["entries"] if e["kind"] == "probe" and e["used_by"] == "images")
    assert row["status"] == "missing" and row["needs"] == "images" and row["installed_by"] == "install.sh"


def test_a_set_key_is_ok_and_its_value_reaches_no_surface(monkeypatch, capsys):
    from types import SimpleNamespace
    from agent import cli
    _keys(monkeypatch, _SENTINEL)
    board = tool_health.probe()
    rows = {e["needs"]: e for e in board["entries"] if e["kind"] == "config"}
    assert {e["status"] for e in rows.values()} == {"ok"}
    assert rows["MISP_URL and MISP_API_KEY"]["detail"] == "MISP_URL, MISP_API_KEY set"
    assert _SENTINEL not in json.dumps(board) + json.dumps(tool_health.problems())
    assert cli._unconfigured_line() == ""
    cli.cmd_doctor(SimpleNamespace(probe=False))
    out = capsys.readouterr().out
    assert "Enrichment key   : VIRUSTOTAL_API_KEY set" in out and _SENTINEL not in out
    monkeypatch.setenv("OTX_API_KEY", " ")
    line = cli._unconfigured_line()
    assert line == ("atlas: not configured — their tools answer 'not configured' when called: "
                    "OTX_API_KEY (enrich.otx_lookup, enrich.passive_dns)")
    cli.cmd_doctor(SimpleNamespace(probe=False))
    out = capsys.readouterr().out
    assert "Enrichment key   : OTX_API_KEY NOT SET" in out and _SENTINEL not in out

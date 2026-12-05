"""Tests for unresolved critical scan timeout gate."""
from tools._gates.critical_scan_timeout import (
    format_blocking_issue,
    unresolved_critical_scan_timeouts,
)


def test_truncated_eventlog_scan_without_retry_is_unresolved():
    entries = [
        {
            "type": "tool_call",
            "call_id": 10,
            "cmd": "dotnet /opt/ez/EvtxECmd.dll -f /case/analysis/evtx_HOST01/SecEvent.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": True,
            "truncated": True,
            "elapsed_seconds": 60,
        },
    ]
    u = unresolved_critical_scan_timeouts(entries)
    assert len(u) == 1
    assert u[0]["call_id"] == 10
    assert "SecEvent.evtx" in (u[0]["path"] or "")
    msg = format_blocking_issue(u)
    assert "truncated" in msg.lower() or "timed out" in msg.lower()
    assert "retry" in msg.lower()


def test_later_non_truncated_retry_clears_debt():
    entries = [
        {
            "type": "tool_call",
            "call_id": 10,
            "cmd": "dotnet /opt/ez/EvtxECmd.dll -f /case/analysis/evtx_HOST01/SecEvent.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": False,
            "truncated": True,
        },
        {
            "type": "tool_call",
            "call_id": 20,
            "cmd": "dotnet /opt/ez/EvtxECmd.dll -f /case/analysis/evtx_HOST01/SecEvent.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": True,
            "truncated": False,
        },
    ]
    assert unresolved_critical_scan_timeouts(entries) == []


def test_unrelated_truncated_strings_ignored():
    entries = [
        {
            "type": "tool_call",
            "call_id": 1,
            "cmd": "strings -a big.bin",
            "mcp_tool": "strings_strings_extract",
            "success": True,
            "truncated": True,
        },
    ]
    assert unresolved_critical_scan_timeouts(entries) == []


def test_truncated_grep_under_hayabusa_outdir_not_critical():
    """Path segment 'hayabusa_…' must not fake critical auth-scan debt."""
    entries = [
        {
            "type": "tool_call",
            "call_id": 30,
            "cmd": (
                "grep -i powershell "
                "/case/analysis/hayabusa_WS01/hayabusa_Eventlog.jsonl"
            ),
            "mcp_tool": "misc_batch_run",
            "success": True,
            "truncated": True,
        },
    ]
    assert unresolved_critical_scan_timeouts(entries) == []


def test_evtxecmd_on_same_path_clears_truncated_scan():
    entries = [
        {
            "type": "tool_call",
            "call_id": 10,
            "cmd": "dotnet /opt/ez/EvtxECmd.dll -f /case/analysis/evtx_HOST01/SecEvent.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": False,
            "truncated": True,
        },
        {
            "type": "tool_call",
            "call_id": 20,
            "cmd": (
                "dotnet EvtxECmd.dll -f /case/analysis/evtx_HOST01/SecEvent.evtx "
                "--csv /case/analysis/out"
            ),
            "mcp_tool": "ez_evtxecmd",
            "success": True,
            "truncated": False,
        },
    ]
    assert unresolved_critical_scan_timeouts(entries) == []


def test_evtxecmd_on_parent_dir_clears_truncated_child():
    entries = [
        {
            "type": "tool_call",
            "call_id": 10,
            "cmd": "dotnet /opt/ez/EvtxECmd.dll -f /case/hosts/HOST01/SecEvent.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": False,
            "truncated": True,
        },
        {
            "type": "tool_call",
            "call_id": 20,
            "cmd": "dotnet EvtxECmd.dll -d /case/hosts/HOST01 --csv /case/analysis/out",
            "mcp_tool": "ez_evtxecmd",
            "success": True,
            "truncated": False,
        },
    ]
    assert unresolved_critical_scan_timeouts(entries) == []


def test_other_host_evtx_does_not_clear_by_basename_alone():
    """Multi-host estates share Security.evtx names — basename ≠ clearance."""
    entries = [
        {
            "type": "tool_call",
            "call_id": 1,
            "cmd": "dotnet EvtxECmd.dll -f /case/hosts/A/Security.evtx",
            "mcp_tool": "ez_ez_evtxecmd",
            "success": False,
            "truncated": True,
        },
        {
            "type": "tool_call",
            "call_id": 2,
            "cmd": "EvtxECmd -f /case/hosts/B/Security.evtx --csv /out",
            "mcp_tool": "ez_evtxecmd",
            "success": True,
            "truncated": False,
        },
    ]
    u = unresolved_critical_scan_timeouts(entries)
    assert len(u) == 1
    assert u[0]["call_id"] == 1


def test_a_quoted_directory_operand_clears_whole():
    from core.executor import command_line
    from tools._gates.critical_scan_timeout import _clearing_prefixes
    for d in ("/cases/CASE-A/mnt/CORP-WS01/Logs(1)", "/cases/CASE-A/mnt/CORP-WS01/Event Logs"):
        line = command_line(["dotnet", "EvtxECmd.dll", "-d", d, "--csv", "/cases/CASE-A/analysis/out"])
        assert d in _clearing_prefixes(line)
    older = "dotnet EvtxECmd.dll -d /cases/CASE-A/mnt/CORP-WS01/Logs(1) --csv /cases/CASE-A/analysis/out"
    assert "/cases/CASE-A/mnt/CORP-WS01/Logs(1)" in _clearing_prefixes(older)


def _scan(argv, *, call_id, truncated):
    from core.executor import command_line
    return {"type": "tool_call", "call_id": call_id, "cmd": command_line(argv),
            "mcp_tool": "ez_evtxecmd", "success": True, "truncated": truncated}


def test_a_quoted_spaced_evtx_path_is_one_key_its_folder_clears_and_another_hosts_file_does_not():
    """The quoted word is the path whole: a cut at its space left a tail
    (``Logs/Security.evtx``) that the same-named file of another host shares."""
    ws1 = "/cases/CASE-A/mnt/CORP-WS01/C/Windows/System32/winevt/Event Logs"
    ws2 = "/cases/CASE-A/mnt/CORP-WS02/C/Windows/System32/winevt/Event Logs"
    cut = _scan(["EvtxECmd", "-f", ws1 + "/Security.evtx", "--csv", "/cases/CASE-A/analysis/out"], call_id=1, truncated=True)
    assert [u["path"] for u in unresolved_critical_scan_timeouts([cut])] == [ws1 + "/Security.evtx"]
    folder = _scan(["EvtxECmd", "-d", ws1, "--csv", "/cases/CASE-A/analysis/out"], call_id=2, truncated=False)
    assert unresolved_critical_scan_timeouts([cut, folder]) == []
    same = _scan(["EvtxECmd", "-f", ws1 + "/Security.evtx", "--csv", "/cases/CASE-A/analysis/out"], call_id=3, truncated=False)
    assert unresolved_critical_scan_timeouts([cut, same]) == []
    other = _scan(["EvtxECmd", "-f", ws2 + "/Security.evtx", "--csv", "/cases/CASE-A/analysis/out"], call_id=4, truncated=False)
    assert [u["call_id"] for u in unresolved_critical_scan_timeouts([cut, other])] == [1]
    odd = "/cases/CASE-A/mnt/CORP-WS01/Users/jane.o'doe/Logs/Security.evtx"
    q = _scan(["EvtxECmd", "-f", odd, "--csv", "/cases/CASE-A/analysis/out"], call_id=5, truncated=True)
    assert [u["path"] for u in unresolved_critical_scan_timeouts([q])] == [odd]


def test_an_older_bare_evtx_line_keys_and_clears_as_written():
    cut = {"type": "tool_call", "call_id": 1, "success": True, "truncated": True, "mcp_tool": "ez_evtxecmd",
           "cmd": "EvtxECmd -f /cases/CASE-A/mnt/CORP-WS01/Logs/Security.evtx --csv /cases/CASE-A/analysis/out"}
    assert [u["path"] for u in unresolved_critical_scan_timeouts([cut])] == [
        "/cases/CASE-A/mnt/CORP-WS01/Logs/Security.evtx"]
    folder = dict(cut, call_id=2, truncated=False, cmd="EvtxECmd -d /cases/CASE-A/mnt/CORP-WS01/Logs --csv /cases/CASE-A/analysis/out")
    assert unresolved_critical_scan_timeouts([cut, folder]) == []
    other = dict(folder, cmd="EvtxECmd -f /cases/CASE-A/mnt/CORP-WS02/Logs/Security.evtx --csv /cases/CASE-A/analysis/out")
    assert len(unresolved_critical_scan_timeouts([cut, other])) == 1


def test_a_shell_command_string_is_code_and_the_path_inside_it_keys_and_clears():
    """A quoted command string that ends in the .evtx is code, not one path:
    its key is the path inside it, so the same host's folder or file run
    clears it. A key holding the program and its flags is cleared by nothing,
    and the refusal then repeats on every retry."""
    logs = "/cases/CASE-A/mnt/CORP-WS01/Logs"
    spaced = "/cases/CASE-A/mnt/CORP-WS01/C/Windows/System32/winevt/Event Logs"
    out = "/cases/CASE-A/analysis/out"
    # No interpreter in front: a quoted word is a path only from its first character.
    held = _scan(["watch", "-n", "5", f"EvtxECmd -f {logs}/Security.evtx"], call_id=9, truncated=True)
    assert [u["path"] for u in unresolved_critical_scan_timeouts([held])] == [logs + "/Security.evtx"]
    for wrap in (["sh", "-c"], ["timeout", "600", "bash", "-lc"]):
        for program in ("EvtxECmd", "/opt/tools/EvtxECmd", "/usr/bin/dotnet /opt/tools/EvtxECmd.dll"):
            cut = _scan(wrap + [f"{program} -f {logs}/Security.evtx"], call_id=1, truncated=True)
            assert [u["path"] for u in unresolved_critical_scan_timeouts([cut])] == [logs + "/Security.evtx"]
            folder = _scan(["EvtxECmd", "-d", logs, "--csv", out], call_id=2, truncated=False)
            assert unresolved_critical_scan_timeouts([cut, folder]) == []
            typed = _scan(["EvtxECmd", "-f", logs + "/Security.evtx", "--csv", out], call_id=3, truncated=False)
            assert unresolved_critical_scan_timeouts([cut, typed]) == []
            # The retry through such a string clears a typed truncation.
            assert unresolved_critical_scan_timeouts([dict(typed, truncated=True), dict(cut, call_id=4, truncated=False)]) == []
            for tail in ("", f" --csv {out}"):
                nested = _scan(wrap + [f"{program} -f '{spaced}/Security.evtx'{tail}"], call_id=5, truncated=True)
                assert [u["path"] for u in unresolved_critical_scan_timeouts([nested])] == [spaced + "/Security.evtx"]
                assert unresolved_critical_scan_timeouts(
                    [nested, _scan(["EvtxECmd", "-d", spaced, "--csv", out], call_id=6, truncated=False)]) == []
                other = _scan(["EvtxECmd", "-f", spaced.replace("WS01", "WS02") + "/Security.evtx"], call_id=7, truncated=False)
                assert [u["call_id"] for u in unresolved_critical_scan_timeouts([nested, other])] == [5]

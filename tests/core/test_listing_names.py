"""Every registered tool the lexical listing rule names a listing is pinned
here as a listing or as a content reader (core.coverage_ledger
.is_listing_tool, CONTENT_READERS_NAMED_AS_LISTINGS): a new tool whose name
reads like a listing fails this test until someone decides which it is."""
from __future__ import annotations

from core.coverage_ledger import (CONTENT_READERS_NAMED_AS_LISTINGS, _LISTING_TOOL_RE, is_listing_tool,
                                  is_probe_tool, listed_tool_name, reads_content)
from core.work_order import tool_kind

# Names, metadata, catalogs, hex views, a stat of an entry or block, a name
# or hash lookup, a schema, an identification: no content read.
LISTINGS = {
    "archive_list_7z", "claim_list_recommendations", "ese_esedb_info", "img_losetup_list", "img_vshadow_list", "job_list",
    "misc_list_investigation_tasks", "misc_regripper_list_plugins", "monitor_list_watchers",
    "plaso_info", "plaso_list_parsers", "respond_list_actions", "strings_file_identify",
    "strings_file_identify_directory", "strings_hexdump", "table_schema", "tsk_blkstat", "tsk_ffind", "tsk_fls",
    "tsk_hfind", "tsk_ils", "tsk_index_find", "tsk_istat", "velo_client_info", "velo_list_clients", "vol_info",
}


# Container and filesystem descriptions no probe counts (NON_PROBE_TOOLS):
# the rule names them listings as well, so the work order files them as
# listings, never as reads.
NON_PROBE_LISTINGS = {"ewf_info", "img_bde_info", "img_vmdk_chain_info", "tsk_fsstat", "tsk_mmstat"}


def test_every_listing_named_tool_is_decided():
    from tools.tool_capabilities import registered_tool_schemas
    named = {listed_tool_name(e[0]) for e in registered_tool_schemas()}
    by_rule = {n for n in named if _LISTING_TOOL_RE.search(n) and is_probe_tool(n)}
    assert by_rule == LISTINGS | CONTENT_READERS_NAMED_AS_LISTINGS, sorted(by_rule ^ (LISTINGS | CONTENT_READERS_NAMED_AS_LISTINGS))


def test_the_content_readers_read_and_close_read_items():
    for name in CONTENT_READERS_NAMED_AS_LISTINGS:
        assert reads_content(name) and not is_listing_tool(name) and tool_kind(name) == "read", name
    for name in LISTINGS:
        assert not reads_content(name) and tool_kind(name) == "listing", name
    for name in NON_PROBE_LISTINGS:
        assert not is_probe_tool(name) and is_listing_tool(name) and tool_kind(name) == "listing", name


# The registered search-family tools a call can give no selection (every
# required argument is a view argument, core.work_order._VIEW_KEYS), and
# the arguments that select in them. A new such tool, or a new argument of
# one, fails here until it is decided: a view argument (an unfiltered call
# with it still reads the rows) or a selection (named here).
UNSELECTED_SEARCHES = {"table_query": {"where", "time_start", "time_end"}, "search_intel_sweep": {"ids"},
                       "search_index_status": set()}


def test_every_argument_of_a_search_tool_that_can_show_rows_unselected_is_decided():
    from core.work_order import _VIEW_KEYS
    from tools.tool_capabilities import registered_tool_schemas
    found = {}
    for name, schema, *_rest in registered_tool_schemas():
        name = listed_tool_name(name)
        if tool_kind(name) == "search" and set(schema.get("required") or []) <= _VIEW_KEYS:
            found[name] = set(schema.get("properties") or {}) - _VIEW_KEYS
    assert found == UNSELECTED_SEARCHES


def test_the_device_log_parser_reads_its_whole_input(tmp_path):
    """A device installed after many thousand lines is in the inventory: no
    head cap stands behind the content credit."""
    from core.device_inventory import parse_device_install_log
    filler = "".join(f"     dvi: filler line {n}\n" for n in range(50_000))
    log = tmp_path / "setupapi.dev.log"
    log.write_text("[Device Install Log]\n[BeginLog]\n" + filler
                   + ">>>  [Device Install (Hardware initiated) - USB\\VID_ABCD&PID_0002\\late-device]\n"
                   + ">>>  Section start 2031/03/04 10:00:00.000\n<<<  Section end 2031/03/04 10:00:01.000\n",
                   encoding="utf-8")
    inv = parse_device_install_log(str(log))
    assert inv["device_count"] == 1 and inv["devices"][0]["identity"] == "vidpid:abcd:0002"


def test_the_capture_readers_set_no_packet_count(monkeypatch):
    """Both capture readers run over every packet (no -c): a successful call
    read the capture."""
    import tools.network as N
    seen = []
    monkeypatch.setattr(N, "run", lambda cmd, **kw: seen.append(cmd) or {"success": True, "stdout": ""})
    monkeypatch.setattr(N, "run_with_output_file", lambda cmd, **kw: seen.append(cmd) or {"success": True, "stdout": ""})
    monkeypatch.setattr(N, "assert_output_safe", lambda *a, **k: None, raising=False)
    for fn in (N.tcpdump_list_connections, N.http_session_inventory):
        try:
            fn("evidence/capture.pcap")
        except Exception:  # noqa: BLE001 - only the command is looked at
            pass
    assert len(seen) == 2 and all("-c" not in cmd for cmd in seen)

"""A record scan from the start to the end that left records out
(misc.evtx_filter under event ids or a window) declares what it kept on its
trace entry (``read_filter``): its call is done, its log is read in part.
A scan that kept every record stays a whole read; the last page of a chain
always declares. The python-evtx reader is the invented in-memory log of
test_inprocess_deadline (30 records, event ids 1000-1002 in turn)."""
from __future__ import annotations

import os

import core.execution_log as elog
from tests.tools.test_inprocess_deadline import (  # noqa: F401 - the fixture
    _fake_log,
    case,
)


def _entry(r):
    return next(e for e in elog.log._entries if e.get("call_id") == r["_atlas_call_id"])


def test_a_scan_to_the_end_that_left_records_out_declares_its_filter(case, monkeypatch):
    _root, evtx = case
    _fake_log(monkeypatch, [])
    from core.coverage_ledger import read_extent, read_part
    from tools.misc import evtx_filter
    r = evtx_filter(evtx, "1001")
    e = _entry(r)
    assert r["success"] is True and e.get("scan") is None and read_extent(e) is None   # the call is done
    assert e["read_filter"] == {"file": os.path.realpath(evtx), "tool": "misc.evtx_filter",
                                "filter": "event ids 1001", "scanned": 30, "chain": False,
                                "matched": 10, "whole": "ez.evtxecmd", "dump": "misc.evtx_dump"}
    mark = read_part(e)
    assert mark["kind"] == "filter" and mark["filters"] == ["event ids 1001"] and (mark["done"], mark["total"]) == (10, 30)
    w = _entry(evtx_filter(evtx, "1001", time_start="2031-01-01"))
    assert w["read_filter"]["filter"] == "event ids 1001 and window 2031-01-01 to ..."


def test_a_scan_that_kept_every_record_is_a_whole_read(case, monkeypatch):
    _root, evtx = case
    _fake_log(monkeypatch, [])
    from core.coverage_ledger import read_part
    from tools.misc import evtx_filter
    e = _entry(evtx_filter(evtx, "1000,1001,1002"))
    assert "read_filter" not in e and read_part(e) is None


def test_the_last_page_of_a_chain_always_declares(case, monkeypatch):
    _root, evtx = case
    _fake_log(monkeypatch, [])
    from tools.misc import evtx_filter
    cursor = evtx_filter(evtx, "1000,1001,1002", max_results=12)["resume"]["resume_from"]
    page = evtx_filter(evtx, "1000,1001,1002", max_results=12, resume_from=cursor)
    cursor = page["resume"]["resume_from"]
    last = evtx_filter(evtx, "1000,1001,1002", max_results=12, resume_from=cursor)
    e = _entry(last)
    assert last["success"] is True and e.get("scan") is None
    # Every record of its own page matched; nothing says the pages before kept all.
    assert e["read_filter"]["matched"] == e["read_filter"]["scanned"] and e["read_filter"]["chain"] is True

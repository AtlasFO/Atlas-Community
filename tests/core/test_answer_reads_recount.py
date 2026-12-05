"""The answer sheet's READS lines give a work item's state as the finish and
the report count it (work_order.reads_of): an item that failed or stayed due
and was read by a later call is that read, from the live log and from a trace
on disk alike. Invented fixtures only (CASE-A, CASE-B, CORP-WS01, jane.doe);
no model is called."""
from __future__ import annotations

import core.execution_log as elog
from core import answer_synthesis as A
from tests.core.test_answer_compose import GRAPH, _task
from tests.core.test_evidence_identity import (  # noqa: F401 - the fixture
    IMG,
    _traced,
    case,
)

INNER = "Users/jane.doe/Root - Mailbox/Inbox.txt"


def _failed_item(root):
    """A planned read whose first call failed: the item is stored failed."""
    from core import evidence_identity as ei
    ei.reset_cache()
    item = elog.log.add_work_item("director", ["task-0001"], "tsk_icat", {"path": IMG, "inner_path": INNER}, "x")
    bad = elog.log.record_tool_call(cmd=f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", success=False,
                                    truncated=False, retries=0, exit_code=1, stderr="read error",
                                    failure_class="tool_error")
    elog.log.annotate_tool_call(bad, mcp_tool="tsk_icat")
    elog.log.close_items_for_call("tsk_icat", {}, [elog.log.index().by_call_id[bad]])
    assert item["status"] == "failed"
    return item, bad


def _line(root, item) -> str:
    reads = A.answer_sheet(_task(), GRAPH, [], case_dir=root)["reads"]
    return next(r["text"] for r in reads if r["id"] == f"w{item['call_id']}")


def test_a_failed_item_a_later_call_read_is_a_read_on_the_sheet(case, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    root, _ = case
    item, bad = _failed_item(root)
    owed = elog.log.add_work_item("plan", ["task-0001"], "table_table_grep", {"path": "evidence/a.csv"}, "a")
    assert owed["status"] == "due"
    before = A.answer_sheet(_task(), GRAPH, [], case_dir=root)
    assert before["reads"][0]["id"] == f"w{item['call_id']}"                 # an unfinished read comes first
    assert f": failed by call {bad}" in before["reads"][0]["text"]
    good = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    after = A.answer_sheet(_task(), GRAPH, [], case_dir=root)
    line = _line(root, item)
    assert line.endswith(f": read by call {good}") and "failed" not in line and "read error" not in line
    assert item["status"] == "failed"                                        # the stored word is not rewritten here
    assert [r["id"] for r in after["reads"]] == [f"w{owed['call_id']}", f"w{item['call_id']}"]   # ranked as a read
    # What the composer is shown changed, so the answer composed from the
    # failure is not served again.
    assert A.sheet_fingerprint(before, GRAPH) != A.sheet_fingerprint(after, GRAPH)


def test_a_due_item_read_before_it_was_planned_is_a_read_on_the_sheet(case, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    root, _ = case
    from core import evidence_identity as ei
    ei.reset_cache()
    good = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    item = elog.log.add_work_item("director", ["task-0001"], "tsk_icat", {"path": IMG, "inner_path": INNER}, "x")
    item.update(status="due", basis_call_id=None, outcome="")
    assert _line(root, item).endswith(f": read by call {good}")


def test_a_trace_on_disk_is_recounted_once_per_version(case, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    root, _ = case
    item, _bad = _failed_item(root)
    good = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    live = _line(root, item)
    elog.log._flush()
    # The log moves on to another case: the first is read from its document.
    (tmp_path / "other" / "analysis").mkdir(parents=True)
    elog.log.configure("CASE-B", str(tmp_path / "other" / "analysis" / "CASE-B_trace.json"), save_session=False)
    A._WORK_ITEMS_CACHE.clear()
    from core import work_order as W
    runs = []
    real = W.reads_of
    monkeypatch.setattr(W, "reads_of", lambda *a, **k: runs.append(1) or real(*a, **k))
    assert _line(root, item) == live == f"tsk_icat {IMG} {INNER}: read by call {good}"
    assert _line(root, item) == live and len(runs) == 1
    # The case reached through a link is the same case: the same line.
    (tmp_path / "link").symlink_to(root, target_is_directory=True)
    assert _line(tmp_path / "link", item) == live


def test_a_recount_that_cannot_be_read_leaves_the_stored_word(case, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    root, _ = case
    item, bad = _failed_item(root)
    _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    from core import work_order as W

    def broken(*a, **k):
        raise OSError("index unreadable")
    monkeypatch.setattr(W, "reads_of", broken)
    assert f": failed by call {bad}" in _line(root, item)


def test_a_failed_recount_from_disk_is_not_kept_for_the_trace_version(case, monkeypatch, tmp_path):  # noqa: F811
    """An index busy for one pass is not that trace version's answer: the
    next pass over the unchanged trace recounts."""
    monkeypatch.setenv("ATLAS_WORK_ORDER", "1")
    root, _ = case
    item, bad = _failed_item(root)
    good = _traced(f"icat -o 206848 {root}/mnt/CORP-WS01/disk 300-128-1", "tsk_icat")
    elog.log._flush()
    (tmp_path / "other" / "analysis").mkdir(parents=True)
    elog.log.configure("CASE-B", str(tmp_path / "other" / "analysis" / "CASE-B_trace.json"), save_session=False)
    A._WORK_ITEMS_CACHE.clear()
    from core import work_order as W
    real = W.reads_of

    def broken(*a, **k):
        raise OSError("index busy")
    monkeypatch.setattr(W, "reads_of", broken)
    assert f": failed by call {bad}" in _line(root, item) and not A._WORK_ITEMS_CACHE
    monkeypatch.setattr(W, "reads_of", real)
    assert _line(root, item).endswith(f": read by call {good}")

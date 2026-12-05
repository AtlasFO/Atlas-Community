"""A review point's words are a snapshot of the claims they name. Once a
named claim is replaced in other words or withdrawn, the review, the work
order, a wording point and the report keep the words with what changed
under them ("(C1 named here was replaced by C2 after these words)"), and
the live ends join CLAIMS.
Invented fixtures only
(CORP-WS01, CORP-DC01, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

import core.execution_log as elog
import tools.reasoning as R
from core import claim_graph as cg
from core import review_rulings as RR
from core import work_order as W
from tests.core.test_parsed_state import case  # noqa: F401 - the fixture
from tests.core.test_review_points import (  # noqa: F401 - the fixtures
    _label_id,
    _points,
    _review,
    three,
)

OLD = "On CORP-DC01 12 accounts were created by jane.doe between 2031-03-04 10:00 and 10:40."
NEW = "On CORP-DC01 11 accounts were created by jane.doe between 2031-03-04 10:00 and 10:40."
FIRST = "The first account creation on CORP-DC01 was at 2031-03-04 10:00:12."
ASK = "C0001 counts the creations but the detail of the 12 account creations was never read; C0003 dates the first"


def _node(cid: str, statement: str, finding: int | None = None, tier: str = "LIKELY", **kw) -> dict:
    return {"id": cid, "kind": "claim", "status": "new", "confidence": tier, "statement": statement,
            "host": "CORP-DC01", "source_finding_call_id": finding, **kw}


def _add(root, node: dict) -> None:
    g = cg.load_graph(root)
    g.setdefault("nodes", {})[node["id"]] = node
    cg.save_graph(root, g)


def _withdraw(root, cid: str) -> None:
    g = cg.load_graph(root)
    g["nodes"][cid]["status"] = "withdrawn"
    cg.save_graph(root, g)


def _section(user: str, head: str) -> str:
    return user.split(head, 1)[1].split("\n\n", 1)[0]


@pytest.fixture
def raised(three):
    """An EVIDENCE point on CORP-DC01 whose words name C0001 and C0003."""
    root, label = three
    _r, seen = _review("BLOCKERS: None")
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {
        "C0001": _node("C0001", OLD, 101), "C0003": _node("C0003", FIRST, 103)}, "edges": []}), encoding="utf-8")
    _r, made = _review(f"BLOCKERS:\n- EVIDENCE | CORP-DC01 | {_label_id(seen, label)} | {ASK}")
    pid = next(p["call_id"] for p in _points() if p["source_ref"].get("point") != "wording")
    return root, pid, made["cid"], label


def _row(root, pid) -> dict:
    return next(p for p in W.open_points(elog.log, str(root)) if p["id"] == pid)


def test_named_claims_resolve_a_replaced_id_and_a_trace_id_to_the_current_claim_first():
    g = {"nodes": {"C0001": _node("C0001", OLD, 101, status="superseded", superseded_by="C0004"),
                   "C0004": _node("C0004", NEW, 104, merged_finding_call_ids=[101])}}
    rows, every = RR.claim_rows(g), RR.claim_rows(g, every=True)
    assert [r["id"] for r in rows] == ["C0004"] and {r["id"] for r in every} == {"C0001", "C0004"}
    assert RR.claim_refs("C0001 and finding 101 disagree", rows) == ["C0004"]
    assert RR.claim_refs("C0001 and finding 101 disagree", rows, every) == ["C0001", "C0004"]


def test_a_fresh_point_keeps_its_words(raised):
    root, pid, cid, label = raised
    row = _row(root, pid)
    assert row["over"] == []
    _r, seen = _review("BLOCKERS: None")
    assert f"P{pid} | EVIDENCE | CORP-DC01 | {label} | {ASK}" in seen["user"]
    assert W.point_line(row).startswith(f"P{pid} CORP-DC01, {label}") and ASK in W.point_line(row)


def test_a_replaced_and_a_withdrawn_claim_keep_the_words_with_what_changed_under_them(raised):
    root, pid, cid, label = raised
    _add(root, _node("C0004", NEW, 104))
    assert cg.supersede(root, "C0001", "C0004", reason="re-counted")["success"]
    row = _row(root, pid)
    assert row["over"] == [("C0001", "C0004"), ("C0003", "C0003")]
    _r, seen = _review("BLOCKERS: None")
    points = _section(seen["user"], "OPEN REVIEW POINTS")
    assert f"P{pid} | EVIDENCE | CORP-DC01 | {label} | {ASK} (C0001 named here was replaced by C0004 after these " \
        "words)" in points and "raised by review" not in points
    assert "C0004" in R._ruling_blocks(elog.log)[3]
    line = W.point_line(row)        # the analyst keeps the ask its step is read for
    assert line.startswith(f"P{pid} CORP-DC01, {label}") and ASK in line and "raised by review" not in line
    assert f"(C0001 named here was replaced by C0004 after these words) (review, call {cid})" in line
    _withdraw(root, "C0003")
    row = _row(root, pid)
    assert row["over"] == [("C0001", "C0004"), ("C0003", "")]
    lines = W.report_lines(elog.log, str(root))
    assert f'- Not determined (review, call {cid}): "{ASK}" (C0001 named here was replaced by C0004; C0003 named ' \
        f"here was withdrawn after these words); CORP-DC01, {label}" in "\n".join(lines)


def test_the_live_end_stays_in_claims_under_a_tight_bound(raised, monkeypatch):
    root, pid, _cid, _label = raised
    _add(root, _node("C0004", NEW, 104))
    assert cg.supersede(root, "C0001", "C0004", reason="re-counted")["success"]
    for n in range(10, 40):
        _add(root, _node(f"C00{n}", f"On CORP-DC01 a service was installed at 2031-03-04 11:{n}.", 200 + n,
                         tier="CONFIRMED"))
    full = R._synth_bound
    monkeypatch.setattr(R, "_synth_bound", lambda block: 600 if block == "claims" else full(block))
    listed = R._ruling_blocks(elog.log)[3]
    assert "C0004" in listed and "C0003" in listed and len(listed) < 20


def test_a_wording_point_keeps_its_words_with_what_changed_under_them(three):
    root, _label = three
    (root / ".atlas" / "claim_graph.json").write_text(json.dumps({"nodes": {
        "C0001": _node("C0001", OLD, 101), "C0005": _node("C0005", FIRST, 105)}, "edges": []}), encoding="utf-8")
    _review("BLOCKERS:\n- WORDING | C0001 | 12 is in no cited row; C0005 already dates the first creation")
    pid = next(p["call_id"] for p in _points() if p["source_ref"]["point"] == "wording")
    _add(root, _node("C0002", NEW, 102))
    assert cg.supersede(root, "C0001", "C0002", reason="re-recorded")["success"]
    row = _row(root, pid)
    assert row["over"] == [] and "12 is in no cited row" in W.point_line(row)        # its own chain is its flow
    _add(root, _node("C0006", FIRST.replace("10:00:12", "10:00:13"), 106))
    assert cg.supersede(root, "C0005", "C0006", reason="re-read")["success"]
    row = _row(root, pid)
    assert row["over"] == [("C0005", "C0006")]
    _r, seen = _review("BLOCKERS: None")
    points = _section(seen["user"], "OPEN REVIEW POINTS")
    assert ("12 is in no cited row; C0005 already dates the first creation (C0005 named here was replaced by C0006 "
            "after these words)") in points and "raised by review" not in points
    assert "(C0005 named here was replaced by C0006 after these words)" in W.point_line(row)

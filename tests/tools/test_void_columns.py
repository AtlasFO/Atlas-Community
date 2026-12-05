"""A table result says when a column it filtered or grouped on holds no
value in any row (tools.tabular._empty_columns): the schema names the
columns without values, a query, a pivot and a stack carry void_columns and
a note at the head of the result, and a zero over such a column is no valid
zero. A table's columns are the reader's header names, never the first
row's cells alone, and a record shorter than the header is a ragged row.
Invented fixtures only (10.0.0.x, 203.0.113.x, jane.doe, dates in 2031)."""
from __future__ import annotations

import json

import pytest

from core.stack import stack
from tools import tabular
from tools.tabular import table_pivot, table_query, table_schema

NAMES = ["num", "date", "time", "src", "action", "dst", "service", "proto", "rule", "user", "bytes", "info"]


def _fn(tool):
    return getattr(tool, "fn", tool)


def _sparse_export(path, records=200):
    """A one-line export: twelve header names, records of five fields."""
    body = []
    for n in range(records):
        body += [str(n + 1), "4Feb2031", f"10:{n % 60:02d}:01", f"10.0.0.{n % 50 + 1}",
                 "drop" if n % 7 == 0 else "accept"]
    path.write_text(";".join(NAMES + body) + "\n", encoding="utf-8")
    return path


def _plain(path, rows=50, dst=""):
    """A terminated CSV: user holds the placeholder "-", dst is empty."""
    path.write_text("time,src,dst,user,action\n" + "".join(
        f"2031-02-04 10:{i % 60:02d}:00,10.0.0.{i % 5 + 1},{dst},-,{'drop' if i % 7 == 0 else 'accept'}\n"
        for i in range(rows)), encoding="utf-8")
    return path


@pytest.fixture(params=["1", "0"])
def survey(request, monkeypatch):
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", request.param)
    return request.param


# ── the schema ────────────────────────────────────────────────────────────

def test_the_schema_of_a_sparse_export_names_the_columns_that_hold_values(tmp_path):
    p = _sparse_export(tmp_path / "fw.log")
    schema = _fn(table_schema)(str(p))
    sheet = schema["sheets"]["-"]
    assert sheet["columns"] == NAMES
    assert list(sheet)[:4] == ["columns_with_values", "columns_without_values_count",
                               "columns_without_values_note", "columns"]          # before the columns
    assert sheet["columns_with_values"] == NAMES[:5] and sheet["columns_without_values_count"] == 7
    assert sheet["columns_without_values_note"] == \
        "every other column in columns holds no value in any of the 200 rows read"
    assert "columns_without_values" not in sheet and "columns_with_values_count" not in sheet
    assert sheet["rows"] == 200 and sheet["timed_rows"] == 0 and list(sheet).index("timed_rows") == \
        list(sheet).index("rows") + 1
    # Every record is five fields under a header of twelve, and the scan says so.
    assert (schema["header_fields"], schema["row_fields"]) == (12, {"5": 200})
    assert (schema["ragged_rows"], schema["ragged_share"]) == (200, 1.0)
    assert set(sheet["examples"]) == set(NAMES[:5])


def test_the_shorter_list_is_named_and_a_clean_table_says_nothing(tmp_path):
    sheet = _fn(table_schema)(str(_plain(tmp_path / "a.csv")))["sheets"]["-"]
    assert sheet["columns_without_values"] == ["dst", "user"] and sheet["columns_with_values_count"] == 3
    assert "columns_with_values" not in sheet and "columns_without_values_note" not in sheet
    assert sheet["timed_rows"] == sheet["rows"] == 50
    clean = tmp_path / "clean.csv"
    clean.write_text("time,src,dst\n2031-02-04 10:00:00,10.0.0.1,203.0.113.9\n", encoding="utf-8")
    full = _fn(table_schema)(str(clean))
    assert not [k for k in full["sheets"]["-"] if k.startswith("columns_")]
    assert "header_fields" not in full and "row_fields" not in full


def test_a_table_with_no_row_claims_no_empty_column(tmp_path):
    p = tmp_path / "head.csv"
    p.write_text("time,src,dst\n", encoding="utf-8")
    assert not [k for k in _fn(table_schema)(str(p))["sheets"].get("-", {}) if k.startswith("columns_")]
    assert tabular._empty_columns(str(p), None, ["dst"]) == ([], 0, False)


# ── names bind from the header, for every kind ────────────────────────────

def test_a_short_first_record_loses_no_column_name(tmp_path, survey):
    p = tmp_path / "short.csv"
    p.write_text("a,b,c\n1\n2,x,y\n", encoding="utf-8")
    # A filter before any schema: the peek binds the header's names.
    assert _fn(table_query)(str(p), where=["c=y"])["matched_rows"] == 1
    schema = _fn(table_schema)(str(p))
    assert schema["sheets"]["-"]["columns"] == ["a", "b", "c"] and schema["ragged_rows"] == 1


@pytest.mark.parametrize("in_case", [True, False])
def test_a_field_only_a_later_record_names_binds_after_the_schema(tmp_path, in_case):
    if in_case:
        (tmp_path / ".atlas").mkdir()
    p = tmp_path / "records.jsonl"
    p.write_text('{"a": 1}\n{"a": 2, "b": "y"}\n', encoding="utf-8")
    assert _fn(table_schema)(str(p))["sheets"]["-"]["columns"] == ["a", "b"]
    r = _fn(table_query)(str(p), where=["b=y"])
    assert r["success"] and r["matched_rows"] == 1 and "void_columns" not in r


def test_a_row_without_the_column_fails_every_test_on_it(tmp_path):
    """The records of a sparse export are bound as written: the trailing
    columns are absent, not empty cells, and no predicate passes on them."""
    p = _sparse_export(tmp_path / "fw.log")
    for where in (["dst=203.0.113.9"], ["dst!=203.0.113.9"], ["dst~."], ["dst!~x"]):
        r = _fn(table_query)(str(p), where=where)
        assert r["matched_rows"] == 0 and r["void_columns"] == ["dst"], where
    rows = _fn(table_query)(str(p), where=["action=drop"], limit=3)["rows"]
    assert "dst" not in rows[0] and rows[0]["src"] == "10.0.0.1"


# ── a query, a pivot ──────────────────────────────────────────────────────

@pytest.mark.parametrize("build", [_sparse_export, _plain])
def test_a_zero_over_an_empty_column_is_no_valid_zero(tmp_path, survey, build):
    p = build(tmp_path / "table.log")
    r = _fn(table_query)(str(p), where=["dst=203.0.113.9"])
    assert r["success"] and r["matched_rows"] == 0 and r["valid_zero"] is False
    assert list(r)[:4] == ["success", "path", "void_columns", "void_note"] and r["void_columns"] == ["dst"]
    rows = 200 if build is _sparse_export else 50
    first = r["void_note"][:r["void_note"].index(". ") + 1]
    assert first == f"0 of {rows} rows hold a value in dst: this result is no evidence about it, for or against."
    assert len(first) <= 119 and "table_schema lists the columns that hold values" in r["void_note"]
    # As the model gets it: the note starts inside the head every cut keeps.
    rendered = json.dumps({"_atlas_call_id": 4711, "success": True, "path": "evidence/fw/table.log",
                           **{k: v for k, v in r.items() if k not in ("success", "path")}}, indent=2)
    assert rendered.index('"void_note"') < 300
    from agent.toolbox import _truncate
    assert first in _truncate(rendered, 1200)


def test_a_zero_over_a_filled_column_stays_a_valid_zero(tmp_path, survey):
    for p in (_sparse_export(tmp_path / "fw.log"), _plain(tmp_path / "a.csv")):
        r = _fn(table_query)(str(p), where=["action=reject"])
        assert r["matched_rows"] == 0 and r["valid_zero"] is True
        assert "void_columns" not in r and "void_note" not in r
        hit = _fn(table_query)(str(p), where=["action=drop"])
        assert hit["matched_rows"] > 0 and "void_columns" not in hit


def test_a_group_key_and_a_negated_filter_on_an_empty_column_say_so(tmp_path, survey):
    p = _plain(tmp_path / "a.csv")
    pivot = _fn(table_pivot)(str(p), group_by=["dst"])
    assert pivot["groups"] == [{"dst": "", "count": 50}] and pivot["void_columns"] == ["dst"]
    assert list(pivot)[:4] == ["success", "path", "void_columns", "void_note"]
    filtered = _fn(table_pivot)(str(p), group_by=["src"], where=["dst=203.0.113.9"])
    assert filtered["distinct_groups"] == 0 and filtered["void_columns"] == ["dst"]
    assert "void_columns" not in _fn(table_pivot)(str(p), group_by=["src"], where=["action=drop"])
    # Every row passes a negated filter on a column without a value.
    r = _fn(table_query)(str(p), where=["dst!=203.0.113.9"])
    assert r["matched_rows"] == 50 and r["void_columns"] == ["dst"] and r["valid_zero"] is False
    both = _fn(table_query)(str(p), where=["dst=203.0.113.9", "user=jane.doe"])
    assert both["void_columns"] == ["dst", "user"] and "no evidence about them" in both["void_note"]


def test_a_filter_that_selects_the_empty_cell_itself_is_its_own_count(tmp_path, survey):
    """A placeholder ("-") is no value, so a search for a value in its
    column is void; a filter for the placeholder or the empty cell asked
    for exactly those rows."""
    p = _plain(tmp_path / "a.csv")
    assert _fn(table_query)(str(p), where=["user=jane.doe"])["void_columns"] == ["user"]
    for where in (["user=-"], ["dst="], ["dst~^$"], ["dst~^-?$"]):
        r = _fn(table_query)(str(p), where=where)
        assert r["matched_rows"] == 50 and "void_columns" not in r, where
    assert _fn(table_query)(str(p), where=["user!=-"])["void_columns"] == ["user"]
    # A regex that also matches the placeholder asked for a value: said, beside its rows.
    loose = _fn(table_query)(str(p), where=["user~."])
    assert loose["matched_rows"] == 50 and loose["void_columns"] == ["user"]
    preds = tabular._parse_where(["c=NULL", "d=x", "e!=-", "f~^$", "g~."])
    assert tabular._void_asked(preds, ["k"]) == ["k", "d", "e", "g"]


def test_a_filter_for_the_empty_cell_that_counts_none_is_the_columns_zero(tmp_path, survey):
    """A record that does not hold the cell, or another placeholder than the
    one asked, fails a filter for the empty cell: its zero over a column
    without values is the column's, never a valid zero."""
    fw = _sparse_export(tmp_path / "fw.log")
    for where in (["dst="], ["dst=-"], ["dst~^$"]):
        r = _fn(table_query)(str(fw), where=where)
        assert r["matched_rows"] == 0 and r["valid_zero"] is False and r["void_columns"] == ["dst"], where
    r = _fn(table_query)(str(_plain(tmp_path / "a.csv")), where=["user="])
    assert r["matched_rows"] == 0 and r["valid_zero"] is False and r["void_columns"] == ["user"]
    piv = _fn(table_pivot)(str(fw), group_by=["src"], where=["dst="])
    assert piv["distinct_groups"] == 0 and piv["void_columns"] == ["dst"]
    preds = tabular._parse_where(["c=NULL", "d=x", "f~^$"])
    assert tabular._void_asked(preds, ["k"], counted=False) == ["k", "c", "d", "f"]


def test_a_window_and_a_filter_on_an_empty_column(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_TABLE_TIME_ARGS", "1")
    p = _plain(tmp_path / "a.csv")
    r = _fn(table_query)(str(p), where=["dst=203.0.113.9"], time_start="2031-02-04", time_end="2031-02-04")
    assert r["matched_rows"] == 0 and r["untimed_rows"] == 0 and r["valid_zero"] is False
    assert r["void_columns"] == ["dst"]


# ── what is known is kept per file version ────────────────────────────────

def _passes(monkeypatch):
    seen = []
    real = tabular._iter_rows

    def counted(path, sheet, stats=None):
        seen.append(path)
        return real(path, sheet, stats)
    monkeypatch.setattr(tabular, "_iter_rows", counted)
    return seen


@pytest.mark.parametrize("in_case", [True, False])
def test_the_schema_pass_answers_the_calls_after_it(tmp_path, monkeypatch, in_case):
    if in_case:
        (tmp_path / ".atlas").mkdir()
    p = _plain(tmp_path / "a.csv")
    _fn(table_schema)(str(p))
    seen = _passes(monkeypatch)
    assert tabular._empty_columns(str(p), None, ["dst", "src", "user"]) == (["dst", "user"], 50, False)
    assert seen == []                                               # no second pass
    # A header written later keeps what is known of the same file version.
    tabular._cache_headers(str(p), None, ["time", "src", "dst", "user", "action"])
    assert tabular._void_known(str(p), None)["empty"] == {"dst": 50, "user": 50}
    assert tabular._cached_headers(str(p), None) == ["time", "src", "dst", "user", "action"]
    # A changed file is read again.
    _plain(p, rows=60, dst="203.0.113.9")
    assert tabular._empty_columns(str(p), None, ["dst", "user"]) == (["user"], 60, False)
    assert len(seen) == 1


def test_an_unknown_column_costs_one_pass_and_a_filled_one_ends_it_early(tmp_path, monkeypatch):
    p = _plain(tmp_path / "a.csv", rows=400)
    rows_read = []
    real = tabular._iter_rows

    def counted(path, sheet, stats=None):
        for item in real(path, sheet, stats):
            rows_read.append(1)
            yield item
    monkeypatch.setattr(tabular, "_iter_rows", counted)
    assert tabular._empty_columns(str(p), None, ["src"]) == ([], 0, False) and len(rows_read) == 1
    assert tabular._empty_columns(str(p), None, ["dst"]) == (["dst"], 400, False) and len(rows_read) == 401
    assert tabular._empty_columns(str(p), None, ["dst", "src"]) == (["dst"], 400, False) and len(rows_read) == 401


def test_a_pass_the_scan_bound_ended_speaks_of_the_first_rows_only(tmp_path, monkeypatch):
    p = _plain(tmp_path / "a.csv", rows=120)
    monkeypatch.setattr(tabular, "MAX_SCAN_ROWS", 40)
    assert tabular._empty_columns(str(p), None, ["dst"]) == (["dst"], 40, True)
    assert not tabular._void_known(str(p), None).get("empty")       # never kept as the table's
    note = tabular._void_fields(str(p), None, ["dst"])["void_note"]
    assert note.startswith("0 of the first 40 rows read hold a value in dst:")
    schema = _fn(table_schema)(str(p))
    assert schema["sheets"]["-"]["columns_without_values"] == ["dst", "user"]
    assert schema["sheets"]["-"]["columns_without_values_note"] == \
        "they hold no value in any of the first 40 rows read (the scan bound ended the pass)"
    assert schema["sheets"]["-"]["row_count_truncated_at"] == 40
    assert not tabular._void_known(str(p), None).get("empty")
    assert tabular._void_known(str(p), None)["filled"] == ["action", "src", "time"]


# ── the stack ─────────────────────────────────────────────────────────────

@pytest.fixture
def case(tmp_path):
    for sub in (".atlas", "analysis", "evidence"):
        (tmp_path / sub).mkdir()
    return tmp_path


def test_a_stack_names_the_sources_whose_column_holds_no_value(case):
    _plain(case / "evidence" / "a.csv")
    _plain(case / "evidence" / "b.csv", dst="203.0.113.9")
    r = stack(str(case), "evidence/*.csv", ["src"], ["dst=203.0.113.9"], "common", None, 25, 0)
    assert r["success"] and list(r)[:3] == ["success", "void_sources", "void_note"]      # at the head
    assert r["void_sources"] == {"evidence/a.csv": ["dst"]} and "void_columns" not in r
    assert r["void_note"].startswith("No row of 1 of the 2 source(s) holds a value in the columns void_sources "
                                     "names for it: this result is no evidence about such a column in that source")
    # What the result shows of the column is scoped to the source that holds it.
    assert "for or against; what it shows of such a column holds for the other 1 source(s) only, so a statement " \
           "about it names them. The cells" in r["void_note"]
    by = {s["source"]: s for s in r["sources"]}
    assert by["evidence/a.csv"]["void_columns"] == ["dst"] and by["evidence/a.csv"]["rows"] == 0
    assert "void_columns" not in by["evidence/b.csv"] and by["evidence/b.csv"]["rows"] == 50
    # Void in every source: the columns stand at the top as well, and no source is left to scope to.
    _plain(case / "evidence" / "b.csv")
    every = stack(str(case), "evidence/*.csv", ["src"], ["dst=203.0.113.9"], "common", None, 25, 0)
    assert every["void_columns"] == ["dst"] and set(every["void_sources"]) == {"evidence/a.csv", "evidence/b.csv"}
    assert "for or against. The cells" in every["void_note"] and "holds for the other" not in every["void_note"]
    # A filled column, the index and a prior call's rows make no such claim.
    clean = stack(str(case), "evidence/*.csv", ["src"], ["action=drop"], "common", None, 25, 0)
    assert "void_sources" not in clean and "void_note" not in clean
    assert "void_sources" not in stack(str(case), "index", ["extension"], None, "common", None, 25, 0)


def test_a_source_the_call_did_not_count_is_never_named_void(case):
    """The void pass is taken once a source is counted: a table the window
    cannot bound is in errors, never in void_sources; a filter for the empty
    cell is asked when its source counted no row."""
    (case / "evidence" / "a.csv").write_text("time,src,dst\n" + "".join(
        f"2031-02-04 10:00:{i:02d},10.0.0.1,203.0.113.9\n" for i in range(20)), encoding="utf-8")
    (case / "evidence" / "b.csv").write_text("src,dst\n" + "10.0.0.2,\n" * 20, encoding="utf-8")
    r = stack(str(case), "evidence/*.csv", ["dst"], ["src=10.0.0.2"], "common", None, 25, 0,
              "2031-02-04 00:00:00", "2031-02-05 00:00:00")
    assert "void_sources" not in r and "void_note" not in r
    assert [s["source"] for s in r["sources"]] == ["evidence/a.csv"]
    assert any(e.startswith("evidence/b.csv: no time column") for e in r["errors"])
    _plain(case / "evidence" / "c.csv")
    none = stack(str(case), "evidence/c.csv", ["src"], ["user="], "common", None, 25, 0)
    assert none["void_sources"] == {"evidence/c.csv": ["user"]} and none["sources"][0]["rows"] == 0
    some = stack(str(case), "evidence/c.csv", ["src"], ["user=-"], "common", None, 25, 0)
    assert "void_sources" not in some and some["sources"][0]["rows"] == 50


def test_the_across_column_and_a_group_key_are_asked_too(case):
    _plain(case / "evidence" / "a.csv")
    r = stack(str(case), "evidence/a.csv", ["dst"], None, "rare", "user", 25, 0)
    assert r["void_sources"] == {"evidence/a.csv": ["dst", "user"]} and r["void_columns"] == ["dst", "user"]


def test_one_line_exports_are_counted_by_the_row_loop_alone_and_together(case, monkeypatch):
    """No line of an export without terminators is a record: neither the
    native pass nor the grep narrowing reads it, and several such tables
    are counted in one call, as databases are."""
    import core.stack as S
    monkeypatch.setattr(S, "_gawk", lambda: "")
    _sparse_export(case / "evidence" / "fw1.log")
    _sparse_export(case / "evidence" / "fw2.log", records=100)
    one = stack(str(case), "evidence/fw1.log", ["src"], ["action=drop"], "rare", None, 5, 0)
    assert one["sources"] == [{"source": "evidence/fw1.log", "unit": "evidence/fw1.log", "rows": 29,
                               "counted": "rows"}]
    both = stack(str(case), ["evidence/fw1.log", "evidence/fw2.log"], ["action"], None, "common", None, 5, 0)
    assert both["success"] and "errors" not in both
    assert [(s["rows"], s["counted"]) for s in both["sources"]] == [(200, "rows"), (100, "rows")]
    void = stack(str(case), ["evidence/fw1.log", "evidence/fw2.log"], ["src"], ["dst=203.0.113.9"], "common",
                 None, 5, 0)
    assert void["void_columns"] == ["dst"] and void["distinct_groups"] == 0
    assert tabular._unterminated("a;b;c\n1;2;3") and not tabular._unterminated("a;b\n1;2\n3;4\n")


# ── the trace stamp and the view ──────────────────────────────────────────

def test_the_trace_keeps_the_table_and_its_columns(tmp_path):
    from core.middleware import _VOID_NAMES, _VOID_SOURCES, _result_meta
    p = _plain(tmp_path / "a.csv")
    meta = _result_meta(_fn(table_query)(str(p), where=["dst=203.0.113.9"]))
    assert meta["void_sources"] == {str(p): ["dst"]} and "void_columns" not in meta
    assert "void_sources" not in _result_meta(_fn(table_query)(str(p), where=["action=drop"]))
    stacked = _result_meta({"success": True, "void_sources": {"evidence/a.csv": ["dst"], "evidence/b.csv": []},
                            "void_columns": ["dst"]})
    assert stacked["void_sources"] == {"evidence/a.csv": ["dst"]} and "void_sources_cut" not in stacked
    assert "void_sources" not in _result_meta({"success": True, "void_columns": ["dst"]})   # no table named
    # Bounded, and what the bound leaves out is counted.
    many = _result_meta({"success": True, "void_sources": {f"evidence/t{i}.csv": [f"c{j}" for j in range(40)]
                                                           for i in range(_VOID_SOURCES + 7)}})
    assert len(many["void_sources"]) == _VOID_SOURCES and many["void_sources_cut"] == 7
    assert all(len(cols) == _VOID_NAMES for cols in many["void_sources"].values())


def test_the_shrunk_view_keeps_the_void_keys(tmp_path):
    from core.tool_result_view import _CONTROL_KEEP, render_rows_view
    assert {"void_columns", "void_note"} <= _CONTROL_KEEP
    p = _plain(tmp_path / "a.csv")
    r = _fn(table_query)(str(p), where=["dst!=203.0.113.9"], limit=50)
    r["filler"] = "x" * 3000                                        # forces the header down to its control keys
    out = render_rows_view(r, 2600, 4711, tool="table_table_query")
    assert out is not None
    data = json.loads(out[0])
    assert "filler" not in data and data["void_columns"] == ["dst"]
    assert data["void_note"].startswith("0 of 50 rows hold a value in dst: this result is no evidence about it")

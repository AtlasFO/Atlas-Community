"""The where grammar of table_query, table_pivot and the stack: one tokenizer
(tools.tabular.split_where_item) ends an unquoted column at its first
operator character and takes the whole run of operator characters there as
the operator, which has to be one of _OPS. Invented fixtures only
(CORP-WS01, jane.doe, 10.0.0.x, 203.0.113.x)."""
from __future__ import annotations

import json

import pytest

from core import work_order as W
from core.input_kind import csv_dialect
from core.stack import stack
from tools import tabular as T
from tools.tabular import table_pivot, table_query

ROWS = [
    # n, account, dst, event_id, workstation
    ("1", "jane.doe", "10.0.0.5", "4624", "CORP-WS01"),
    ("2", "CORP-WS01$", "203.0.113.7", "4624", "<none>"),
    ("3", "ad$min", "10.0.0.9", "4625", "CORP-WS02"),
    ("4", "john.roe", "198.51.100.3", "4634", "<none>"),
    ("5", "CORP-DC01$", "10.0.0.1", "4624", "CORP-DC01"),
]
ALL = {r[0] for r in ROWS}
TEN = {"1", "3", "5"}


def _fn(tool):
    return getattr(tool, "fn", tool)


@pytest.fixture
def table(tmp_path):
    p = tmp_path / "corp-dc01-logons.csv"
    p.write_text("n,account,dst,event_id,workstation\n" + "".join(",".join(r) + "\n" for r in ROWS))
    return str(p)


def _q(path, where, **kw):
    return _fn(table_query)(path=path, where=where, limit=50, **kw)


def _ns(result):
    assert result["success"], result
    return {r["n"] for r in result["rows"]}


@pytest.mark.parametrize("survey", ["0", "1"])
def test_a_negated_regex_and_its_regex_partition_the_column(table, monkeypatch, survey):
    monkeypatch.setenv("ATLAS_TABLE_SURVEY", survey)
    for neg_item, pos_item in (("dst!~^10\\.", "dst~^10\\."), ("dst !~ ^10\\.", "dst ~ ^10\\.")):
        neg, pos = _q(table, [neg_item]), _q(table, [pos_item])
        assert _ns(pos) == TEN and _ns(neg) == ALL - TEN, neg_item
        assert "columns_rewritten" not in neg and "columns_rewritten" not in pos


def test_the_pivot_and_the_stack_read_the_same_partition(table, tmp_path):
    def pivot(item):
        r = _fn(table_pivot)(path=table, group_by=["n"], where=[item])
        assert r["success"] and "columns_rewritten" not in r, r
        return {g["n"] for g in r["groups"]}
    assert pivot("dst!~^10\\.") == ALL - TEN and pivot("dst~^10\\.") == TEN
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "analysis").mkdir()
    (case / "analysis" / "corp-dc01-logons.csv").write_text(open(table).read())

    def stacked(item):
        r = stack(str(case), "analysis/*-logons.csv", ["n"], [item], "common", None, 25, 0)
        assert r.get("success", True) and not r.get("errors"), r
        return {g["n"] for g in r["groups"]}
    assert stacked("dst!~^10\\.") == ALL - TEN and stacked("dst~^10\\.") == TEN


@pytest.mark.parametrize("item,run", [
    ("event_id==4624", "=="), ("event_id<>4624", "<>"), ("account=~doe", "=~"), ("event_id=>4624", "=>"),
    ("event_id=<4625", "=<"), ("event_id!==4624", "!=="), ("account!jane", "!"), ("account! ~jane", "!"),
    ("event_id~=4624", "~="), ("account~~jane", "~~"), ("account!~=jane", "!~="), ("account!~~jane", "!~~"),
    ("workstation~<none>", "~<"),
])
def test_a_mistyped_operator_is_refused_by_name_with_every_operator_listed(table, item, run):
    r = _q(table, [item])
    assert r["success"] is False and f"unknown operator {run!r}" in r["error"], r
    assert all(op in r["error"] for op in T._OPS) and "goes in quotes" in r["error"]


def test_a_value_starting_with_an_operator_character_is_quoted_or_spaced(table):
    for item in ("workstation='<none>'", 'workstation="<none>"', "workstation= <none>", "workstation = <none>",
                 "workstation~ ^<none>$", "workstation~'^<'"):
        assert _ns(_q(table, [item])) == {"2", "4"}, item
    assert _ns(_q(table, ["workstation!~'^<'"])) == {"1", "3", "5"}


def test_operator_characters_inside_a_value_parse_as_written(table):
    assert T.split_where_item("msg~(?<=x)a") == ("msg", "~", "(?<=x)a")
    assert T.split_where_item("path=C:\\PROGRA~1\\x") == ("path", "=", "C:\\PROGRA~1\\x")
    assert T.split_where_item("msg~a>=b") == ("msg", "~", "a>=b")
    assert _ns(_q(table, ["account~(?<=j)ane"])) == {"1"}
    assert _ns(_q(table, ["account~^ad$min$"])) == set() and _ns(_q(table, ["account~^ad\\$min$"])) == {"3"}


@pytest.mark.parametrize("op", T._OPS)
def test_every_operator_round_trips_and_no_column_keeps_an_operator_character(op):
    cols = [("account", "account"), ("Source User", "Source User"), ("`Size(>1MB)`", "Size(>1MB)"),
            ('"Logon Type (2=Interactive)"', "Logon Type (2=Interactive)"), ("'a~b'", "a~b")]
    vals = [("x", "x"), ("a b", "a b"), ("C:\\x~1", "C:\\x~1"), ("(?<=a)b", "(?<=a)b"), ("'q'", "q"), ("", "")]
    for col, want_col in cols:
        for val, want_val in vals:
            for item in (f"{col}{op}{val}", f"{col} {op} {val}", f" {col}  {op}{val} "):
                got = T.split_where_item(item)
                assert got == (want_col, op, want_val), item
                assert got[0][-1] not in T._OP_CHARS
        for lead in ("<none>", "=x", "~y", "!z"):
            assert T.split_where_item(f"{col}{op} {lead}") == (want_col, op, lead)


def test_a_row_without_the_column_matches_neither_regex_operator():
    for op in ("~", "!~", "!=", "="):
        preds = T._parse_where([f"dst{op}x"])
        assert T._matches({"account": "jane.doe"}, preds) is False, op


def test_the_table_query_description_states_every_operator_and_the_quoting_rule():
    doc = _fn(table_query).__doc__
    where = doc[doc.index("where:"):doc.index("columns:")]
    assert all(op in where for op in T._OPS) and "'column!~regex'" in where
    assert "no\n      other operator" in where or "no other operator" in " ".join(where.split())
    assert "goes in quotes" in where


def test_the_quoting_examples_quote_the_value_alone_after_an_equality_and_a_regex(table):
    # A model copies the shape it is shown: an example inside quotes of its
    # own reads as "quote the whole item", which _where_text takes off again.
    # The equality example's value starts with an operator character, so its
    # quotes are needed. The regex example is anchored: every pattern the
    # refusal meets is unanchored (an anchored one starts with ^, no operator
    # character, and parses), and a model repairing a starts-with pattern
    # copies the example's anchor back while a match-anywhere pattern stays
    # unanchored. Its limit: an anchored regex example never needs its quotes.
    doc = _fn(table_query).__doc__
    where = " ".join(doc[doc.index("where:"):doc.index("columns:")].split())
    refusal = _q(table, ["workstation~<n"])["error"]
    for text in (where, refusal):
        for example, parsed in (("column='<none>'", ("column", "=", "<none>")),
                                ("column~'^<n'", ("column", "~", "^<n"))):
            assert example in text, (example, text)
            assert f'"{example}"' not in text and f"'{example}'" not in text, text
            assert T.split_where_item(example) == parsed
        assert "column~'<n'" not in text, text
    with pytest.raises(ValueError, match="unknown operator"):
        T.split_where_item("column=<none>")
    assert _ns(_q(table, ["workstation~'^<n'"])) == {"2", "4"}
    assert _ns(_q(table, ["workstation~^<n"])) == {"2", "4"}


def test_a_whole_item_in_one_pair_of_quotes_is_read_without_them(table):
    for q in "\"'`":
        assert _ns(_q(table, [f"{q}account=jane.doe{q}"])) == {"1"}, q
    assert T.split_where_item('"account"="jane.doe"') == ("account", "=", "jane.doe")
    with pytest.raises(ValueError, match="unparseable predicate"):
        T.split_where_item('"account"')


def test_the_or_rewrite_names_only_items_the_parser_takes(table):
    assert T._or_rewrite_hint("account<>jane OR account<>bob") is None
    r = _q(table, ["account<>jane OR account<>bob"])
    assert r["gate"] == "unsupported_where_dialect" and r["rewrite_hint"] is None
    hint = T._or_rewrite_hint("account!~jane OR account=bob")
    assert hint and "where=['account!~jane'] then where=['account=bob']" in hint
    assert T._or_rewrite_hint("a=1 AND b=2 OR c=3") is None


def test_the_doubled_escape_hint_reads_only_regex_items():
    assert T._doubled_escape_hint(["ip~^\\\\d+"]) and T._doubled_escape_hint(["ip ~ ^\\\\d+"])
    assert T._doubled_escape_hint(["ip!~^\\\\d+"]) == "" and T._doubled_escape_hint([3, "ip=\\\\d"]) == ""


def test_a_header_holding_an_operator_character_is_never_another_column(tmp_path):
    p = tmp_path / "corp-fs01-files.csv"
    p.write_text("n,Size,Size(>1MB),Logon Type (2=Interactive)\n1,5,yes,10\n2,9,no,2\n")
    for unquoted, header in (("Size(>1MB)=yes", "Size(>1MB)"), ("Logon Type (2=Interactive)=10",
                                                                "Logon Type (2=Interactive)")):
        r = _q(str(p), [unquoted])
        assert r["success"] is False and r["gate"] == "schema_columns_absent", r
        assert f"where=['`{header}`=value']" in r["error"] and "rows" not in r
    assert _ns(_q(str(p), ["`Size(>1MB)`=yes"])) == {"1"}
    assert _ns(_q(str(p), ['"Logon Type (2=Interactive)"=10'])) == {"1"}
    assert _ns(_q(str(p), ["Size>6"])) == {"2"}
    assert T._resolve_column_name("Size(", ["Size", "Size(>1MB)"]) is None


def test_edges_of_the_tokenizer(table):
    for item in ("=x", "!~x", " ~x", ""):
        with pytest.raises(ValueError, match="unparseable predicate"):
            T.split_where_item(item)
    assert "column!~regex" in _q(table, ["no-operator-here"])["error"]
    assert T.split_where_item("col!=") == ("col", "!=", "") and T.split_where_item("col=") == ("col", "=", "")
    with pytest.raises(ValueError, match="where items are strings"):
        T._parse_where([3])
    assert _q(table, [3])["success"] is False
    assert _fn(table_pivot)(path=table, group_by=["n"], where=[None])["success"] is False


def test_a_negated_item_names_no_search_term():
    def credited(where, term):
        entry = {"type": "tool_call", "cmd": "<py>:table_query", "mcp_tool": "table_table_query",
                 "args": json.dumps({"path": "/cases/x.csv", "where": where})}
        pattern = W._call_view(entry)["pattern"]
        return all(t in pattern for t in W._pattern_terms(term))
    ip = "203.0.113.7"
    assert not credited([f"dst!~{ip}"], ip) and not credited([f"dst!={ip}"], ip)
    assert credited([f"dst={ip}"], ip) and credited(["dst~203\\.0\\.113\\.7"], ip)
    mixed = [f"dst={ip}", "account!~jane.doe"]
    assert credited(mixed, ip) and not credited(mixed, "jane.doe")
    assert credited(json.dumps([f"dst={ip}"]), ip)
    for odd in ([3, None], ["nonsense"], f"dst={ip}", ["dst~(unclosed"]):
        W._call_view({"type": "tool_call", "mcp_tool": "table_table_query",
                      "args": json.dumps({"path": "/cases/x.csv", "where": odd})})
    assert W._held_where([3, "dst~(unclosed", "x!=y"]) == "dst~(unclosed"


def test_an_item_a_longer_header_also_fits_is_refused_with_both_quoted_forms(tmp_path):
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "analysis").mkdir()
    p = case / "analysis" / "corp-fw01-flows.csv"
    p.write_text("n,proto,proto=tcp,account\n1,tcp,1,jane.doe\n2,udp,0,john.roe\n3,tcp=1,0,jane.doe\n")
    for item in ("proto=tcp=1", "proto =tcp= 1", "PROTO=TCP!=0", "proto=tcp==1"):
        for r in (_q(str(p), [item]), T._pivot_table(str(p), ["n"], where=[item]),
                  _fn(table_pivot)(path=str(p), group_by=["n"], where=[item]),
                  stack(str(case), "analysis/*-flows.csv", ["n"], [item], "common", None, 25, 0)):
            assert r["success"] is False and not r.get("rows") and not r.get("groups"), r
            assert "reads two ways" in r["error"] and "where=['`proto=tcp`=value']" in r["error"], r
    assert "where=[\"proto='tcp=1'\"]" in _q(str(p), ["proto=tcp=1"])["error"]
    # Each quoted form is one reading, and an item no header runs past is read as written.
    assert _ns(_q(str(p), ["`proto=tcp`=1"])) == {"1"}
    assert _ns(_q(str(p), ["proto='tcp=1'"])) == {"3"} and _ns(_q(str(p), ["`proto`=tcp=1"])) == {"3"}
    assert _ns(_q(str(p), ["proto=tcp"])) == {"1"}
    assert T.where_two_readings(["account=jane.doe", 3, "", "=x"], ["n", "proto", "proto=tcp", "account"]) == ""


def test_a_negated_regex_without_a_pattern_is_refused(table):
    for item in ("account!~", "account!~''", 'account !~ ""'):
        r = _q(table, [item])
        assert r["success"] is False and "rows" not in r, r
        assert "no pattern after !~" in r["error"] and "column!=''" in r["error"] and "column=''" in r["error"], r
    assert _fn(table_pivot)(path=table, group_by=["n"], where=["account!~"])["success"] is False
    # The two items the refusal names split the column; an empty ~ keeps every row that has it.
    assert _ns(_q(table, ["account!=''"])) == ALL and _ns(_q(table, ["account=''"])) == set()
    assert _ns(_q(table, ["account~"])) == ALL


def _forms(text):
    """The where lists a refusal prints, each decoded as the JSON it is."""
    out, at = [], text.find("where=[")
    while at >= 0:
        items, end = json.JSONDecoder().raw_decode(text, at + len("where="))
        out += items
        at = text.find("where=[", end)
    return out


def _unpaired(item):
    """(refusal text, its printed forms as the tokenizer reads them)."""
    with pytest.raises(ValueError, match="unpaired quote") as e:
        T.split_where_item(item)
    return str(e.value), [T.split_where_item(f) for f in _forms(str(e.value))]


@pytest.mark.parametrize("op", T._OPS)
def test_an_edge_quote_nothing_pairs_is_refused_under_every_operator(table, op):
    # Read as text, the quote made a filter nobody wrote: no row under = and
    # ~, every row under != and !~. The ordered operators refuse it by the
    # quote too, not as a value that is no number.
    for item in [f"n{op}{v}" for v in ("'x", "x'", '"x', "`x", " 'x")] + [f'"n{op}\'x"']:
        with pytest.raises(ValueError, match="unpaired quote"):
            T.split_where_item(item)
        r = _q(table, [item])
        assert r["success"] is False and "rows" not in r and "valid_zero" not in r, r
        assert "unpaired quote" in r["error"] and r.get("gate") != "non_numeric_compare", r


@pytest.mark.parametrize("item,rows", [
    ("workstation~'^<n", {"2", "4"}), ("workstation='<none>", {"2", "4"}),
    ("workstation!='<none>", {"1", "3", "5"}), ("workstation!~'^<n", {"1", "3", "5"})])
def test_the_closed_form_of_the_refusal_runs_as_written(table, item, rows):
    r = _q(table, [item])
    assert r["success"] is False and "rows" not in r, r
    closed, literal = _forms(r["error"])
    assert closed == item + "'" and _ns(_q(table, [closed])) == rows
    assert r["error"].index("Close it") < r["error"].index("Only when the cell itself holds that quote")
    # The literal form is the reading that ran before the rule: the quote as cell text.
    col, op, core = T.split_where_item(closed)
    assert T.split_where_item(literal) == (col, op, "'" + core)
    assert _ns(_q(table, [literal])) == (ALL if op in T.NEGATED_OPS else set())


def test_paired_and_inner_quotes_read_as_written_and_a_cell_with_a_quote_stays_reachable(tmp_path):
    for val, want in (("'x'", "x"), ('"x"', "x"), ("`x`", "x"), ("''", ""), ("O'Brien", "O'Brien"),
                      ("-c 'whoami'", "-c 'whoami'"), ('"O\'Brien"', "O'Brien"), ("`'0123`", "'0123"),
                      # the rule's limit: an edge quote whose character occurs again is read as written
                      ("'it's", "'it's"), ("'jane.doe',", "'jane.doe',")):
        assert T.split_where_item(f"note={val}") == ("note", "=", want), val
    preds = T._parse_where(["code=`'0123`"])
    assert T._matches({"code": "'0123"}, preds) and not T._matches({"code": "0123"}, preds)
    # End to end, on a table read with " as its quote character: the cell
    # that starts with an apostrophe is the literal form's row, the cell
    # without it the closed form's.
    body = "n,code,host\n1,'0123,CORP-WS01\n2,0123,CORP-WS02\n3,x,CORP-WS03\n"
    p = tmp_path / "corp-ws01-codes.csv"
    p.write_text(body)
    assert csv_dialect(body).quotechar == '"'
    r = _q(str(p), ["code='0123"])
    assert r["success"] is False and "rows" not in r, r
    closed, literal = _forms(r["error"])
    assert (closed, literal) == ("code='0123'", "code=`'0123`")
    assert _ns(_q(str(p), [literal])) == {"1"} and _ns(_q(str(p), [closed])) == {"2"}
    assert _ns(_q(str(p), ['code="\'0123"'])) == {"1"}


def test_the_refusal_prints_only_forms_the_next_call_takes_each_a_json_string():
    # Closed form first, literal second, on the item's own head; the printed
    # text is JSON, so a value holding ' and " carries no Python escape.
    for item, core, val in (("cmd='say \"hi", 'say "hi', "'say \"hi"), ("cmd ~ ^<un'", "^<un", "^<un'"),
                            ('"cmd=\'x"', "x", "'x"), ("cmd='x\"", "x", "'x\""),
                            # no quote character is free: the literal form takes the lone one's own
                            ("cmd='a\"b`c", 'a"b`c', "'a\"b`c"), ("cmd=a\"b`c'", 'a"b`c', "a\"b`c'")):
        text, got = _unpaired(item)
        op = "~" if "~" in item else "="
        assert got == [("cmd", op, core), ("cmd", op, val)], (item, text)
        assert text.count("where=[") == 2 and "\\'" not in text, text
    assert _forms(_unpaired("cmd='a\"b`c")[0]) == ["cmd='a\"b`c'", "cmd=''a\"b`c'"]
    assert _forms(_unpaired("cmd = 'x")[0]) == ["cmd = 'x'", "cmd = `'x`"]
    # A value that is the quote alone has no closed form: '' filters on the empty cell.
    for item in ("col~'", "col='", "col = '", "col!~'", "col=\""):
        text, got = _unpaired(item)
        q = item.strip()[-1]
        assert [g[2] for g in got] == [q] and "Close it" not in text, text
        assert q * 2 not in "".join(_forms(text)) and "When the cell itself holds that quote" in text, text
        assert q == '"' or "''" not in text, text
    # A form the next call would refuse is not printed; with none left the text is the rule alone.
    text, got = _unpaired("'workstation='<none>'")
    assert got == [] and "where=[" not in text and "one of a pair around the whole value" in text
    text, got = _unpaired("n>'5")
    assert got == [("n", ">", "5")] and _forms(text) == ["n>'5'"] and "the cell itself" not in text
    assert _unpaired("time>='2031-03-04")[1] == [("time", ">=", "2031-03-04")]
    assert _unpaired("n<'x")[1] == [] and _unpaired("msg~'(open")[1] == []


def test_the_pivot_the_stack_and_the_readers_of_a_filter_refuse_or_skip_the_item(table, tmp_path):
    item = "workstation='<none>"
    case = tmp_path / "case"
    (case / ".atlas").mkdir(parents=True)
    (case / "analysis").mkdir()
    with open(table) as fh:
        (case / "analysis" / "corp-dc01-logons.csv").write_text(fh.read())
    for r in (T._pivot_table(table, ["n"], where=[item]), _fn(table_pivot)(path=table, group_by=["n"], where=[item]),
              stack(str(case), "analysis/*-logons.csv", ["n"], [item], "common", None, 25, 0)):
        assert r["success"] is False and "unpaired quote" in r["error"] and not r.get("groups"), r
    assert W._held_where([item, "account=jane.doe"]) == "account=jane.doe"
    assert T._or_rewrite_hint("account='jane OR account=bob") is None
    assert T._doubled_escape_hint(["dst~'^\\\\d+"]) == ""

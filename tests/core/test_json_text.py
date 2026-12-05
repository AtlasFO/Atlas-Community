"""core.json_text: the JSON-escape primitives, and the comparison sites that
read tool text through them (the quotation gate, the incident map's row
mapping, the frontier's view-quote reading) against the canon each site
used before (frozen below as oracles): every case the oracle accepted is
accepted, except the named ceilings."""
from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest

from core import incident_map as IM
from core.indicators import request_strings
from core.json_text import forms, halved, safe_unescape, undoubled, unescape, unslashed

B = "\\"


# ── the primitives ───────────────────────────────────────────────────────

def test_unescape_decodes_json_escapes_whole_or_cut():
    assert unescape("C:" + B * 2 + "new") == "C:" + B + "new"
    assert unescape(B + "u00e4") == "\u00e4"
    assert unescape(json.dumps("x\U0001F600y")[1:-1]) == "x\U0001F600y"      # a pair is one code point
    assert unescape(B + "ud83d" + "x") == B + "ud83d" + "x"                  # a lone surrogate escape stays
    assert unescape("tail" + B) == "tail" + B and unescape(B + "x") == B + "x"
    assert unescape(B + "u 1ab") == B + "u 1ab" and unescape(B + "u00") == B + "u00"
    full = json.dumps({"path": "C:\\Users\\jane.doe\\Gr\u00f6\u00dfe\\a\"b"}, ensure_ascii=False)
    cut = full[:full.rindex(B * 2) + 1]                                    # cut inside an escape
    assert unescape(cut) == '{"path": "C:\\Users\\jane.doe\\Gr\u00f6\u00dfe\\'
    # Limit: a text cut between a pair's halves keeps the first half as written.
    assert unescape(json.dumps("x\U0001F600")[1:-7]) == "x" + B + "ud83d"


def test_safe_unescape_never_makes_a_control_character():
    raw = "C:" + B + "temp" + B + "new" + B + "Report.txt"
    assert safe_unescape(raw) == raw
    assert safe_unescape(B + '"a' + B + "u00e4" + B + "/") == '"a\u00e4/'
    assert safe_unescape(B + "u0009" + B + "n") == B + "u0009" + B + "n"


def _old_value_forms(value):
    out = [value]
    for ascii_ in (False, True):
        e = json.dumps(value, ensure_ascii=ascii_)[1:-1]
        if e not in out:
            out.append(e)
    if B in value:
        try:
            plain = json.loads('"' + value.replace('"', '\\"') + '"')
        except ValueError:
            plain = None
        if isinstance(plain, str) and plain not in out and not re.search(r"[\x00-\x1f]", plain):
            out.append(plain)
    return list(dict.fromkeys(f.lower() for f in out))


@pytest.mark.parametrize("value", ["C:\\temp\\new", "a\\nb", "C:\\new\\tool.exe", "C:\\\\Users\\\\Public", "J\u00e4ger",
                                   "C:\\Users\\Public\\kit_tool.exe"])
def test_forms_keep_the_former_forms_first(value):
    from tools._gates._citation import value_forms
    old = _old_value_forms(value)
    assert value_forms(value)[:len(old)] == old


def test_forms_of_raw_escaped_and_quoted_values():
    raw = "C:" + B + "temp" + B + "new"
    assert not any(re.search(r"[\x00-\x1f]", f) for f in forms(raw))
    assert "C:\\Users\\Public" in forms("C:\\\\Users\\\\Public")
    assert '-c "x"' in forms("-c " + B + '"x' + B + '"') and forms("a")[0] == "a"


def test_forms_read_a_copy_one_or_two_levels_down_and_keep_a_unc_head():
    unc = B * 2 + "srv" + B + "c$" + B + "share"
    assert not any(f.startswith(B + "s") for f in forms(unc))            # never \srv: a local path's tail
    assert unc in forms(_esc(unc)) and unc in forms(_esc(_esc(unc)))
    path = "C:" + B + "Users" + B + "jane.doe"
    assert path in forms(_esc(_esc(path)))
    bsq = 'dir "C:' + B + 'dir' + B + '" /s'
    assert bsq in forms(bsq.replace(B, B * 2, 1))                       # \" read literal, as stored
    assert '"' + _esc(path) + '"' in forms('"' + path + '"')            # a wrapped value as a JSON string


def test_cut_arguments_and_excerpts_decode_through_unescape():
    from core.entities import scan_text
    from core.indicators import _parsed_args
    cut = json.dumps({"path": "C:\\Users\\jane.doe\\Gr\u00f6\u00dfe", "note": "a\tb"}, ensure_ascii=True)
    pairs, keys = _parsed_args({"args": cut[:-1] + ', "more": "x'})
    assert pairs["path"] == "C:\\Users\\jane.doe\\Gr\u00f6\u00dfe" and pairs["note"] == "a\tb" and "more" in keys
    assert scan_text(json.dumps({"v": "x\U0001F600y C:\\temp"})[:-3]) == '{"v": "x\U0001F600y C:\\tem'


def _old_unslashed(t):
    return re.sub(r'\\(?=")', "", re.sub(r"\\{2,}", lambda m: "\\", str(t or "")))


def test_unslashed_halved_and_undoubled():
    for t in (B * 3 + '"a', "a" + B * 4 + "b" + B + '"', B * 2 + "srv" + B + "c$", "C:" + B + "Public" + B * 2 + '"'):
        assert unslashed(t) == _old_unslashed(t)
    assert halved("Public" + B * 2 + '"') == "Public" + B + '"' and halved(B + '"x' + B + '"') == '"x"'
    assert undoubled(B * 2 + "srv" + B + "c$") == B * 2 + "srv" + B + "c$"
    assert undoubled("C:" + B * 2 + "x" + B * 2 + "y") == "C:" + B + "x" + B + "y"


# ── the grid: raw values x shown or stored text x the model's copy ─────────

VALUES = {
    "path-Uj": "C:" + B + "Users" + B + "jane.doe" + B + "x=1.txt",
    "path-tn": "C:" + B + "Users" + B + "temp" + B + "new=1.log",
    "upper": "C:" + B + "Temp" + B + "New" + B + "Report.txt",
    "quoted-cmd": '"C:' + B + 'x.exe" /c run now',
    "lf": "key=alpha\nbeta value",
    "umlaut": "Gr\u00f6\u00dfe=12 /srv/data/x",
    "unc": B * 2 + "srv" + B + "c$" + B + "share x=1",
    "trail": "C:" + B + "Users" + B + "Public" + B,
    "bsq": 'dir "C:' + B + "dir" + B + '" /s',
    "escq": "-c " + B + '"x' + B + '" --run now',
}


def _esc(t, ascii_=False):
    return json.dumps(t, ensure_ascii=ascii_)[1:-1]


def _copies(raw):
    d1 = _esc(raw)
    return {"d0": raw, "d1": d1, "d2": _esc(d1), "d3": _esc(_esc(d1)), "ascii": _esc(raw, True),
            "mixed": raw.replace(B, B * 2, 1), "halved": d1.replace(B * 2, B, 1), "wsfold": " ".join(raw.split()),
            "quoted-d0": '"' + raw + '"', "quoted-d1": '"' + d1 + '"'}


# The cases the former canon accepted that the new one refuses, by
# (surface, value, shown text, copy). frontier: a copy that doubled the
# first backslash of a run and not the next, against a raw text holding an
# escaped quote (halved's stated limit; at the view sites and the shared
# line's decoded cell inside the copy).
CEILINGS = {("frontier", "escq", "raw", "mixed")}
DEPTH3 = "d3"


def test_a_copy_three_levels_deeper_than_the_stored_text_is_refused_before_and_after():
    raw = VALUES["path-Uj"]
    hay = _gate_hays(raw)["json"]                                # stored one level deep
    assert _new_gate(_copies(raw)[DEPTH3], hay, raw)             # two levels deeper: read
    assert not _old_gate(_esc(_copies(raw)[DEPTH3]), hay, raw) and not _new_gate(_esc(_copies(raw)[DEPTH3]), hay, raw)


def _grid(surface, accept_old, accept_new, hays, of=lambda raw: raw):
    """(the cases accept_old takes and accept_new refuses, how many it
    takes that accept_old refused); ``of``: what the model copies (the raw
    value, or the view line that shows it)."""
    regressions, gains = set(), 0
    for name, raw in VALUES.items():
        for hk, hay in hays(raw).items():
            for ck, copy in _copies(of(raw)).items():
                o, n = accept_old(copy, hay, raw), accept_new(copy, hay, raw)
                if o and not n:
                    regressions.add((surface, name, hk, ck))
                gains += bool(n and not o)
    return regressions, gains


# The quotation gate: its former single canon (\" \\ \n replaced in turn).

def _old_gate_norm(t):
    t = t.replace('\\"', '"').replace("\\\\", "\\").replace("\\n", " ")
    return re.sub(r"\s+", " ", t).strip().casefold()


def _old_gate(q, hay, _raw):
    h, n = _old_gate_norm(hay), _old_gate_norm(q)
    return n in h or n.replace(" ", "") in h.replace(" ", "")


def _gate_hays(raw):
    return {"raw": f"line one\n{raw}\nline three", "json": json.dumps({"rows": ["x", raw]}, ensure_ascii=False)}


def _quote_of(copy):
    """The quotation check reads out of a description; a copy holding a quote
    character never reaches it (unreachable through check), so it goes to
    the matching itself as written."""
    from tools._gates.quoted_text_grounding import quoted_source_text
    got = quoted_source_text(f"The output shows `{copy}` there.")
    return got[0] if got else copy


def _new_gate(q, hay, _raw):
    from tools._gates.quoted_text_grounding import _missing
    return not _missing([_quote_of(q)], hay)


def test_the_quote_gate_accepts_every_former_case():
    regressions, gains = _grid("gate", _old_gate, _new_gate, _gate_hays)
    assert regressions <= CEILINGS and not {r for r in regressions if r[0] == "gate"}
    assert gains > 0


def test_quote_gate_rows():
    from tools._gates.quoted_text_grounding import _missing, quoted_source_text
    cmd = 'run "C:' + B + 'x.exe" /c now'
    # A quote holding a double quote: unreachable through check (the
    # quotation pattern admits no quote character), matched both ways.
    assert not quoted_source_text(f"It ran `{cmd}` there.")
    assert _missing([cmd], json.dumps({"rows": [cmd]})) == []
    assert _missing([_esc(cmd)], cmd) == []
    assert _missing(["Gr\u00f6\u00dfe=12 /srv/data"], _esc("Gr\u00f6\u00dfe=12 /srv/data", True)) == []
    assert _missing(["key=alpha beta value"], json.dumps({"v": "key=alpha\nbeta value"})) == []
    assert _missing(["key=alpha" + B * 2 + "nbeta value"], "key=alpha\nbeta value") == []
    upper = "C:" + B + "Temp" + B + "New" + B + "Report.txt"
    assert _missing([upper], upper) == [] and _missing([upper], json.dumps({"v": upper})) == []
    assert _missing([upper], json.dumps({"v": upper.replace("New", "Old")})) == [upper]


def test_an_absent_quote_is_refused_with_the_same_words():
    from types import SimpleNamespace

    from tools._gates import GateContext
    from tools._gates import quoted_text_grounding as g
    absent = "C:" + B + "Users" + B + "jane.doe" + B + "absent_tool.exe --run"
    entries = [{"type": "tool_call", "call_id": 5, "cmd": "<py>:strings_strings_grep", "success": True,
                "stdout_excerpt": json.dumps({"rows": ["C:\\Users\\jane.doe\\other.exe"]})}]
    ctx = GateContext(description=f'The command line was "{absent}".', confidence="LIKELY", tier="LIKELY",
                      source="test", linked_call_id=0, tested_hypothesis_id="",
                      log=SimpleNamespace(_entries=entries), idx=SimpleNamespace(by_call_id={5: entries[0]}),
                      window=[], input_call_ids=[5])
    out = g.check(ctx)
    assert out["error"] == (
        f"quoted_text_grounding: the quoted text \u00ab{absent}\u00bb does not occur in any tool output of this "
        "trace. Quote the line exactly as the tool result shows it (re-run the search if that output has left "
        "the context) or describe it without quotation marks.")


# The incident map: its former canon (each pair halved on both sides; a
# dumped row halved twice).

def _old_fold(t):
    return " ".join(str(t or "").split()).lower()


def _old_match(entry, parts):
    h = lambda t: t.replace("\\\\", "\\")
    want = [c for c in (h(_old_fold(x)) for x in parts) if c]
    if not entry or not want:
        return None
    if all(any(c in a for a in (h(_old_fold(r)) for r in request_strings(entry))) for c in want):
        return None
    raw, rows = IM.IncidentMap._rows(entry)
    structured = raw.lstrip()[:1] in "{["
    lines = [h(_old_fold(ln)) for ln in raw.splitlines()]
    for i, r in enumerate(rows, 1):
        text = h(_old_fold(r) if isinstance(r, str) else _old_fold(h(json.dumps(r, ensure_ascii=False, default=str))))
        if not all(c in text for c in want):
            continue
        if structured:
            return f"5#R{i}"
        n = next((k for k, ln in enumerate(lines, 1) if text and text in ln), 0)
        if n:
            return f"5#L{n}"
    return None


def _map_entries(raw, echo=False):
    args = {"pattern": raw} if echo else {"pattern": "jane.doe"}
    return {"json": {"type": "tool_call", "call_id": 5, "args": args,
                     "stdout_excerpt": json.dumps({"rows": [{"host": "CORP-WS02", "value": raw}]})},
            "text": {"type": "tool_call", "call_id": 5, "args": args, "stdout_excerpt": f"CORP-WS02 {raw}\nother"}}


def _map():
    return object.__new__(IM.IncidentMap)


def _map_new(entry, parts):
    with patch.object(IM.IncidentMap, "_entry", staticmethod(lambda cid: entry)):
        return _map().row_ref_for_cells(5, parts)


def test_the_incident_map_names_every_former_row():
    regressions, gains = _grid("map", lambda c, e, raw: _old_match(e, [c]), lambda c, e, raw: _map_new(e, [c]),
                               _map_entries)
    assert not regressions and gains > 0
    with patch.object(IM.IncidentMap, "_entry", staticmethod(lambda cid: _map_entries(VALUES["unc"])["json"])):
        assert _map().row_ref_for(5, VALUES["unc"]) == "5#R1"


def test_a_cell_inside_the_calls_arguments_names_no_row_before_and_after():
    for name, raw in VALUES.items():
        for hk, entry in _map_entries(raw, echo=True).items():
            # The former echo test compared lowered text with the arguments
            # case folded (core.indicators.request_strings), so a value with
            # a letter whose case fold differs (\u00df) was never an echo.
            assert (_old_match(entry, [raw]) is None) == (name != "umlaut"), (name, hk)
            for ck, copy in _copies(raw).items():
                assert _map_new(entry, [copy]) is None, (name, hk, ck)


def test_a_cell_holding_a_quote_maps_unescaped_and_as_shown():
    cmd = 'run "C:' + B + 'x.exe" /c now'
    entry = _map_entries(cmd)["json"]
    assert _map_new(entry, [cmd]) == "5#R1" and _map_new(entry, [_esc(cmd)]) == "5#R1"
    assert _old_match(entry, [cmd]) is None                     # the dump keeps \" and the halving did not read it
    entry = _map_entries("Gr\u00f6\u00dfe=12 /srv/data")["json"]
    assert _map_new(entry, [_esc("Gr\u00f6\u00dfe=12 /srv/data", True)]) == "5#R1"


# The frontier's reading of a rendered view: its former canon (each pair
# halved), through the real sites.

def _old_norm(t):
    return _old_fold(t).replace("\\\\", "\\")


def _old_view_quote(q):
    q = _old_norm(q).strip().strip(",").strip('"')
    q = re.sub(r"^#\d+\s+", "", q)
    return re.sub(r"(?:\u2026|\.\.\.)\s*$", "", q).strip()


def _old_words(t):
    return " ".join(re.sub(r"[{}\[\]\"':,|]", " ", _old_norm(t)).split())


def _old_held(piece, line):
    p = _old_fold(_old_unslashed(piece))
    return bool(p) and (p in _old_fold(_old_unslashed(line))
                        or p in _old_fold(_old_unslashed(json.dumps(line, ensure_ascii=False)[1:-1])))


def _line(raw):
    return "#1 2031-01-02 10:00 | CORP-WS02 | " + raw


def _view_hays(raw):
    return {"raw": _line(raw), "json": json.dumps({"rows": [_line(raw)]}, ensure_ascii=False)}


def _frontier_old(copy, shown, raw):
    return (_old_view_quote(copy) in _old_norm(shown), _old_words(copy) in _old_words(shown),
            _old_held(copy, _line(raw)))


def _frontier_new(copy, shown, raw):
    from agent.frontier import _held, _norm, _view_quote, _words
    return _view_quote(copy) in _norm(shown), _words(copy) in _words(shown), _held(copy, _line(raw))


def _cell_old(copy, value, _raw):
    return _old_norm(value) in _old_norm(copy)


def _cell_new(copy, value, _raw):
    from agent.frontier import _cell_quoted
    return _cell_quoted(value, copy)


def test_the_frontier_reads_every_former_view_quote():
    regressions, gains = set(), 0
    for site in range(3):
        r, g = _grid("frontier", lambda c, s, raw, site=site: _frontier_old(c, s, raw)[site],
                     lambda c, s, raw, site=site: _frontier_new(c, s, raw)[site], _view_hays, of=_line)
        regressions |= r
        gains += g
    # The shared line's cell: the decoded value (raw) inside the copy, the
    # copy the side searched.
    r, g = _grid("frontier", _cell_old, _cell_new, lambda raw: {"raw": raw}, of=_line)
    regressions |= r
    gains += g
    assert regressions == CEILINGS and gains > 0
    # A value ending in a backslash, the last cell of the JSON view or the
    # shared line's cell; a copy two or more levels deeper than the view is
    # refused before and after.
    raw = VALUES["trail"]
    assert all(_frontier_new(c, _view_hays(raw)["json"], raw)[0] and _cell_new(c, raw, raw)
               for k, c in _copies(_line(raw)).items() if k not in ("d2", DEPTH3))


def _old_cells(quote):
    text = str(quote or "").strip().strip(",").strip('"').replace("\\\\", "\\")
    parts = [p.strip() for p in re.split(r"\s*\|\s*", text) if p.strip()]
    if parts:
        parts[0] = re.sub(r"^#\d+\s*", "", parts[0]).strip()
    out = []
    for p in parts:
        piece = max(re.split(r"\u2026|\.\.\.", p), key=len).strip()
        if piece and piece != "-" and not re.match(r"^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?\S*$", piece):
            out.append(piece)
    return out if len(out) >= 2 or any(len(c) >= 4 for c in out) else []


def test_the_frontier_cells_map_to_every_former_row():
    from agent.frontier import _cells
    m_old = lambda c, e, raw: _old_match(e, _old_cells(c))
    m_new = lambda c, e, raw: _map_new(e, _cells(c))
    regressions, _gains = _grid("cells", m_old, m_new, _map_entries, of=_line)
    assert not regressions


def test_call_holding_reads_quote_and_output_as_before():
    """IncidentMap.call_holding's canon (core.json_text.unslashed, folded)
    is the one it used before, on every copy and stored text of the grid."""
    def old(t):
        return _old_fold(re.sub(r"\\+", lambda _m: "\\", str(t or ""))).replace('\\"', '"')
    for raw in VALUES.values():
        for text in [*_copies(raw).values(), *_gate_hays(raw).values(), *_view_hays(raw).values()]:
            assert IM._fold(unslashed(text)) == old(text), text

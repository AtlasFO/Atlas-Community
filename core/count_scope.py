"""What a count a claim states counts: the selection of the cited read it
equals (the table, the filter, the time window), from that read's own
output and arguments. Two claims on one table may state different counts
of different selections (a window with no filter, one code over the whole
file) and both be right; no reader that compares claims sees the
selection, which lives only in the read's arguments. ``block`` hands the
review each such count with its read's scope (COUNT SCOPES,
tools.reasoning._ruling_blocks). Mechanism only: what a number counts is
read from the call, never decided here."""
from __future__ import annotations

import json
import os
import re
from typing import Any

HEAD = "COUNT SCOPES (each count a claim states, beside the rows its cited read selected: table, filter, window):"

# A count as a statement writes it: a digit run, comma thousands allowed,
# never part of a time, a date, an address, a version, a path or an id
# (no word character, dot, colon, slash, backslash or dash beside it; a
# sentence's full stop after it is fine). Limit: a count written with
# another thousands separator (a dot, a space) does not bind.
_NUMBER_RE = re.compile(r"(?<![\w.:/\\-])(?<!\d,)(\d{1,3}(?:,\d{3})+|\d+)(?![\w:/\\-]|[.,]\d)")
_DIGITS_RE = re.compile(r"\d+")
# Atlas's own references are no counts: the digit run after call or finding,
# a plural's whole list ("calls 465, 468 and 470"). P12 and C0012 touch a
# word character and never bind (_NUMBER_RE). Limit: a count written right
# after a plural's list with a comma ("calls 4, 5, 96 rows") is read as
# the list's and binds nothing.
_REF_RE = re.compile(r"(?i)\b(?:call|finding)\s*#?\d+"
                     r"|\b(?:calls|findings)\s*#?\d+(?:\s*(?:,|and|or|to|-)\s*#?\d+)*")
# A value a where item selects on ("Code~^(K-17|K-22)$" -> K-17, K-22).
_TOKEN_RE = re.compile(r"\w[\w.@$-]*")

# {(trace, call id): the call's counts or None}: a recorded call's output
# never changes. Unbounded per process, one small entry per call read.
_CALLS: dict[tuple[str, int], dict[str, Any] | None] = {}


def _masked(text: str) -> str:
    """``text`` with Atlas's own references (_REF_RE) blanked, positions kept."""
    return _REF_RE.sub(lambda m: " " * len(m.group(0)), text or "")


def numbers(text: str) -> set[int]:
    """The counts a statement writes (_NUMBER_RE), none of its references."""
    return {int(m.group(1).replace(",", "")) for m in _NUMBER_RE.finditer(_masked(text))}


def _is_count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _stack_shape(data: dict) -> bool:
    """A count over several tables (core.stack): its ``sources`` is a list
    of objects, or it carries ``across``/``units_total``. A table_query
    over a table with source columns has a ``sources`` dict of counts by
    source and is one table's read."""
    src = data.get("sources")
    return ("across" in data or "units_total" in data
            or (isinstance(src, list) and any(isinstance(s, dict) for s in src)))


def _call_counts(log, cid: int) -> dict[str, Any] | None:
    """``{"path", "scope", "counts": [(n, label, {col: value} or None)],
    "skip": {numbers}}`` of one analyst read, or None when it binds
    nothing: not a filter read of one table (tools.tabular's table_query,
    table_pivot), a failed call, an output that is no JSON object, a
    stack's output, a scan stopped at its row cap, a pattern search, or a
    read whose scope _scan_scope (or _pivot_scope) cannot state."""
    trace = str(getattr(log, "_path", "") or (log.case_dir() if hasattr(log, "case_dir") else ""))
    slot = (trace, cid)
    if slot in _CALLS:
        return _CALLS[slot]
    out = None
    try:
        out = _read_counts(log, cid)
    except Exception:  # noqa: BLE001 - a read it cannot parse binds nothing
        out = None
    _CALLS[slot] = out
    return out


def _read_counts(log, cid: int) -> dict[str, Any] | None:
    from core.indicators import (
        SPILL_READ_CHARS,
        _entry_tool,
        _output_text,
        _parsed_args,
    )
    from tools._gates.citation_support import _FILTER_TOOLS, _scan_scope
    entry = log.index().by_call_id.get(cid)
    if not isinstance(entry, dict) or entry.get("success") is False:
        return None
    if _entry_tool(entry) not in _FILTER_TOOLS and entry.get("mcp_tool") not in _FILTER_TOOLS:
        return None
    try:
        data = json.loads(_output_text(entry, SPILL_READ_CHARS))
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or _stack_shape(data) or data.get("scan_capped") is True \
            or data.get("pattern"):
        return None
    args = _parsed_args(entry)[0]
    args = args if isinstance(args, dict) else {}
    path = str(args.get("path") or data.get("path") or "")
    if not path:
        return None
    where = args.get("where")
    items = [where] if isinstance(where, str) else list(where) if isinstance(where, (list, tuple)) else []
    scope = _scan_scope(entry) or _pivot_scope(data, items)
    if not scope:
        return None
    # A value the read was asked for (a code, an event id) is no count.
    skip = {int(d) for i in items for d in _DIGITS_RE.findall(str(i))}
    # The values it selected on (an =, !=, ~ or !~ item's value; every
    # group's value below): a claim naming one speaks of that selection.
    names: set[str] = set()
    from tools.tabular import split_where_item
    for i in items:
        try:
            _col, op, val = split_where_item(i)
        except (ValueError, TypeError):
            continue
        if op in ("=", "!=", "~", "!~"):
            names |= {t.strip(".-$") for t in _TOKEN_RE.findall(str(val))}
    window = data.get("matched_rows_all") is not None
    counts: list[tuple[int, str, dict | None]] = []
    if _is_count(data.get("matched_rows")):
        counts.append((data["matched_rows"], "rows matched inside the window" if window else "rows matched", None))
    if _is_count(data.get("matched_rows_all")):
        counts.append((data["matched_rows_all"], "rows matched with no window", None))
    if _is_count(data.get("rows_scanned")):
        counts.append((data["rows_scanned"], "rows scanned", None))
    groups = data.get("groups")
    for g in groups if isinstance(groups, list) else ():
        if not isinstance(g, dict) or not _is_count(g.get("count")):
            continue
        values = {str(k): str(v) for k, v in g.items() if k != "count" and str(v).strip()}
        if not values:
            continue
        skip |= {int(v.strip()) for v in values.values() if v.strip().isdigit()}
        names |= {v.strip() for v in values.values()}
        counts.append((g["count"], "group " + ", ".join(f"{k}={v}" for k, v in values.items()), values))
    # Limit: a value under three characters is no handle (it is a word of
    # every statement); such a selection orders as any other.
    return {"path": path, "scope": scope.strip(), "counts": counts, "skip": skip,
            "names": frozenset(n for n in names if len(n) >= 3)}


def _pivot_scope(data: dict, items: list) -> str:
    """The selection of a count over one table's groups, in _scan_scope's
    form: _scan_scope states none for one that found groups, whose groups
    are its rows. "" without the rows it scanned."""
    by, scanned = data.get("group_by"), data.get("rows_scanned")
    if not isinstance(data.get("groups"), list) or not data["groups"] or not _is_count(scanned):
        return ""
    cols = ", ".join(str(c) for c in by) if isinstance(by, list) else str(by or "?")
    what = " ".join(" and ".join(str(i) for i in items).split())
    what = f"where {what if len(what) <= 120 else what[:117] + '...'}: " if what else ""
    return f" ({what}grouped by {cols}, {scanned} rows scanned)"


def _names(statement: str, value: str) -> bool:
    """Whether the statement names a group's value: casefolded, with no
    word character on either side."""
    return bool(re.search(rf"(?<!\w){re.escape(value.casefold())}(?!\w)", statement.casefold()))


def bindings(log, node: dict) -> list[dict[str, Any]]:
    """The counts ``node``'s statement states that equal a count of one of
    its cited reads (its analyst_call_ids): ``{"n", "call", "label",
    "path", "scope"}`` each. A headline count (rows matched, with or
    without the window, rows scanned) binds by its number; a group's count
    only when the statement names every value of that group. A number that
    is a value the read filtered on or grouped by binds nothing. In the
    statement's order, a bare row count of the file last."""
    statement = str(node.get("statement") or "")
    said = numbers(statement)
    if not said:
        return []
    out: list[dict[str, Any]] = []
    for cid in node.get("analyst_call_ids") or ():
        if not isinstance(cid, int):
            continue
        read = _call_counts(log, cid)
        if not read:
            continue
        labels: dict[int, list[str]] = {}
        for n, label, values in read["counts"]:
            if n not in said or n in read["skip"]:
                continue
            if values is not None and not all(_names(statement, v) for v in values.values()):
                continue
            if label not in labels.setdefault(n, []):
                labels[n].append(label)
        out += [{"n": n, "call": cid, "label": ", ".join(ls), "path": read["path"], "scope": read["scope"],
                 "names": read["names"]} for n, ls in sorted(labels.items())]
    # In the order the statement states them, a file's row count after the counts of what was selected.
    at: dict[int, int] = {}
    for m in _NUMBER_RE.finditer(_masked(statement)):
        at.setdefault(int(m.group(1).replace(",", "")), m.start())
    return sorted(out, key=lambda b: (b["label"] == "rows scanned", at.get(b["n"], 0)))


def _case_path(path: str, case_dir) -> str:
    try:
        from core.provenance import case_form
        return case_form(path, case_dir).replace(os.sep, "/")
    except Exception:  # noqa: BLE001
        return path


def _rewriter(rel: str, case_dir) -> int | None:
    """The call that re-wrote a file after its producer (the attribution
    ledger's ``rewritten_by``), or None."""
    try:
        from core.provenance import load_ledger
        rec = load_ledger(case_dir).get(rel.replace("/", os.sep)) or {}
    except Exception:  # noqa: BLE001
        return None
    x = rec.get("rewritten_by")
    return x if _is_count(x) else None


def _differs(sels: list[dict]) -> bool:
    """Two claims state two different numbers among ``sels``."""
    said = [(i, s["b"]["n"]) for s in sels for i in s["ids"]]
    return any(a != b and m != n for a, m in said for b, n in said)


def _by_number(sels: list[dict]) -> list[dict]:
    """``sels`` taken in turns by number, each number's lines in their
    order, so the first two lines of a table differ whenever it can."""
    by: dict[int, list[dict]] = {}
    for s in sels:
        by.setdefault(s["b"]["n"], []).append(s)
    cols = list(by.values())
    return [c[k] for k in range(max(map(len, cols), default=0)) for c in cols if k < len(c)]


def block(log, nodes: list[dict], bound: int, listed=None) -> tuple[str, list[str]]:
    """COUNT SCOPES within ``bound``: for each (host, table) on which two of
    ``nodes`` (the current claims) state two different counts, the host and
    the case-relative path, then one line per selection (the read, which of
    its counts, the number; the file's row count one selection whichever
    read scanned it) naming every claim that states it, with the read's
    scope as citation_support._scan_scope states it. First, across and
    within tables, the lines whose claim names a value a read of that
    table selected on (a where value, a group's value) that a line of
    another number names too: two counts of one named thing, the shape a
    reader takes for a conflict; then the rest in the claims' order. Each
    part in turns by number. When the table was re-written after its
    producer, each line says whether its read came before or after.
    ``listed``: the claim ids CLAIMS lists (None: all); another claim is
    written with its finding, ``C0012 (finding 40)``, the id the findings
    the review reads carry. A table is cut at a line and kept while its
    lines kept still hold two claims' different numbers; the lines left
    out are counted. Returns (text, the claim ids of the lines kept, in
    order); ("", []) when no table qualifies."""
    case_dir = log.case_dir() if hasattr(log, "case_dir") else None
    tables: dict[tuple[str, str], list[tuple[str, dict]]] = {}
    written: dict[str, str] = {}             # a host as the first claim on it writes it
    said: dict[str, str] = {}
    who: dict[str, str] = {}
    for node in nodes:
        nid = str(node.get("id") or "")
        if not nid:
            continue
        for b in bindings(log, node):
            host = str(node.get("host") or "")
            written.setdefault(host.casefold(), host)
            tables.setdefault((host.casefold(), _case_path(b["path"], case_dir)), []).append((nid, b))
            said[nid] = str(node.get("statement") or "")
            f = node.get("source_finding_call_id")
            who[nid] = f"{nid} (finding {f})" if listed is not None and nid not in listed and f else nid
    shown: list[tuple[bool, str, list[tuple[str, list[str], int]]]] = []
    for (host, rel), bs in tables.items():
        sel: dict[tuple, dict] = {}
        for nid, b in bs:
            k = (None, b["label"], b["n"]) if b["label"] == "rows scanned" else (b["call"], b["label"], b["n"])
            s = sel.setdefault(k, {"b": b, "ids": []})
            if nid not in s["ids"]:
                s["ids"].append(nid)
        sels = list(sel.values())
        if not _differs(sels):
            continue
        values = set().union(*(b["names"] for _i, b in bs))
        # A count of a selection (not the file's row count) whose claim names
        # a selected value another claim names beside another count.
        chosen = [s for s in sels if "rows scanned" not in s["b"]["label"]]
        hot = [s for s in chosen if any(
            _names(said[i], v) and _names(said[j], v)
            for v in values for i in s["ids"] for o in chosen if o["b"]["n"] != s["b"]["n"] for j in o["ids"] if j != i)]
        # The selection more claims state first: one line gives the review
        # the scope of each of them.
        hot.sort(key=lambda s: -len(s["ids"]))
        x = _rewriter(rel, case_dir)
        head = f"{written[host] or '-'} {rel}" + (f" (re-written by call {x})" if x is not None else "") + ":"
        rows = []
        for s in _by_number(hot) + _by_number([s for s in sels if s not in hot]):
            b = s["b"]
            when = "" if x is None else (f"; read before call {x} re-wrote the file" if b["call"] < x
                                         else f"; read after call {x} re-wrote the file")
            rows.append((f"- {', '.join(who[i] for i in s['ids'])} {'states' if len(s['ids']) == 1 else 'state'} "
                         f"{b['n']}: call {b['call']}, {b['label']} {b['scope']}{when}", s))
        shown.append((bool(hot), head, rows))
    shown.sort(key=lambda t: not t[0])
    lines, ids, used, left = [HEAD], [], len(HEAD), 0
    notice = 48
    for _hot, head, rows in shown:
        cost, part = len(head) + 1, []
        for row, s in rows:
            if used + cost + len(row) + 1 + notice > bound:
                break
            part.append((row, s))
            cost += len(row) + 1
        if not _differs([s for _r, s in part]):
            left += len(rows)
            continue
        lines += [head] + [r for r, _s in part]
        ids = list(dict.fromkeys([*ids, *(i for _r, s in part for i in s["ids"])]))
        used += cost
        left += len(rows) - len(part)
    if len(lines) == 1:
        return "", []
    if left:
        lines.append(f"[+{left} count lines not shown: the input bound]")
    return "\n".join(lines), ids

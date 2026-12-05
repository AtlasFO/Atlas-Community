"""The rows a tool call showed the model, as record identities.

An item's progress counts the records its calls showed that no item of the
run showed before (agent.frontier.FrontierRun._own_reads). A record is
named by where it lives, never by how it was rendered:

- a table row that carries its place (``_row``, tools/tabular.py) is
  (source, sheet, row): the same record under another column list, pattern
  or sort is the same record;
- a row that names the earlier output and line it was found in (a search
  over the trace's outputs) is that window;
- a line of a line-row tool (a strings search) is (source, line text);
- any other structured row is a digest of its content, Atlas's own
  bookkeeping keys and the call's echoed arguments left out.

Aggregate rows (group counts) name no record: a new filter or grouping
gives new counts of the same records, so they give no credit.

Only rows the model was shown count: a compact row view's selection
(``view_row_ids``: a dict row's ``_row`` or its 0-based place, a line's
1-based place, core.tool_result_view), or every row of a JSON result the
model received whole. A cut text result names no row.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Optional

# Tools whose rows are counts over groups of records, not records
# (tools/tabular.table_pivot, core/stack).
AGGREGATE_TOOLS = frozenset({"table_table_pivot", "table.table_pivot", "table_pivot"})
ROW_LIST_KEYS = ("hits", "rows", "matches", "results")
_SOURCE_ARGS = ("path", "file", "file_path", "evidence_path", "image", "image_path")


def _digest(text: str) -> str:
    return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).hexdigest()


def _source(arguments: dict, data: dict) -> str:
    """The file the rows come from, one spelling per file: a path that
    exists is taken as its real path (relative or absolute alike)."""
    import os
    src = next((data[k] for k in ("path", "file") if isinstance(data.get(k), str) and data[k]), "") or next(
        (v for k in _SOURCE_ARGS if isinstance(v := (arguments or {}).get(k), str) and v), "")
    try:
        return os.path.realpath(src) if src and os.path.exists(src) else src
    except (OSError, ValueError):
        return src


def _echo(arguments: dict) -> tuple[set[str], set[str]]:
    keys = {str(k) for k in (arguments or {})}
    values = set()
    for v in (arguments or {}).values():
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, (str, int, float)) and str(x).strip():
                values.add(str(x).strip().casefold())
    return keys, values


def _key(row: Any, i: int, source: str, arguments: dict) -> Optional[str]:
    from core.table_rows import INTERNAL_KEYS
    if isinstance(row, str):
        line = " ".join(row.split())
        return f"l|{source}|{line}" if line else None
    if not isinstance(row, dict):
        return None
    if "_row" in row:
        return f"r|{source}|{row.get('_sheet', '')}|{row.get('_row')}"
    if row.get("call_id") is not None and row.get("line_start") is not None:
        return f"w|{row.get('call_id')}|{row.get('line_start')}"
    keys, values = _echo(arguments)
    kept = {k: v for k, v in row.items() if k not in INTERNAL_KEYS and k not in keys
            and not (isinstance(v, str) and v.strip().casefold() in values)}
    if not kept:
        return None
    return "c|" + source + "|" + json.dumps(kept, sort_keys=True, ensure_ascii=False, default=str)


def row_keys(tool: str, arguments: dict, data: Any, shown_ids: Optional[Iterable] = None) -> list[str]:
    """The identities (short digests) of the rows of ``data`` the model was
    shown: those ``shown_ids`` names (a view's selection), else every row."""
    if tool in AGGREGATE_TOOLS or not isinstance(data, dict) or data.get("success") is False:
        return []
    rows = shown_records(data, shown_ids)
    if not rows:
        return []
    source = _source(arguments, data)
    out: list[str] = []
    for i, row in enumerate(rows):
        k = _key(row, i, source, arguments)
        if k:
            out.append(_digest(k))
    return list(dict.fromkeys(out))


def shown_records(data: Any, shown_ids: Optional[Iterable] = None) -> Optional[list]:
    """The records of a result's row list (its first ``ROW_LIST_KEYS``
    list, the one the row view renders; a top-level list is itself the
    rows) that ``shown_ids`` names by the view's place rule (a dict row by
    its ``_row``, else its 0-based place; a text row by its 1-based place),
    every record when ``shown_ids`` is None. None for a result that holds
    no row list (a count, a flat record), [] for an empty one."""
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        rows = next((data[k] for k in ROW_LIST_KEYS if isinstance(data.get(k), list)), None)
        if rows is None:
            return None
    else:
        return None
    if shown_ids is None:
        return list(rows)
    wanted = set(shown_ids)
    return [row for i, row in enumerate(rows)
            if ((i + 1) if isinstance(row, str) else row.get("_row", i) if isinstance(row, dict) else None) in wanted]


def no_row_terms(data: Any) -> list[str]:
    """The terms a search result says no row of its whole source holds: its
    alternatives block's unmatched list and its terms_with_no_row."""
    if not isinstance(data, dict):
        return []
    blk = data.get("alternatives")
    out = [*(blk["unmatched"] if isinstance(blk, dict) and isinstance(blk.get("unmatched"), list) else []),
           *(data.get("terms_with_no_row") if isinstance(data.get("terms_with_no_row"), list) else [])]
    return [t for t in out if isinstance(t, str)]


# The marker the toolbox puts where it cut a text result to the session's
# limit (agent.toolbox._truncate): what precedes it is the text's head, what
# follows its tail. Writer and reader share it here.
def cut_marker(omitted: int) -> str:
    return (f"\n[... {omitted} characters omitted \u2014 full output is in "
            f"the execution trace / exports ...]\n")


CUT_MARK_RE = re.compile(r"\n\[\.\.\. \d+ characters omitted \u2014 full output is in the execution trace "
                         r"/ exports \.\.\.\]\n")
# The notes put before a result's own text: the note of a handle read from
# its copy (agent.toolbox.Toolbox.call) and the loop's line of an auto-loaded
# namespace. The one definition; agent.toolbox.result_head reads past it.
HEAD_NOTE = r"\[namespace auto-loaded\]\n|\[[^\]\n]*? was read from its copy\] "
HEAD_NOTES_RE = re.compile(f"(?:{HEAD_NOTE})+")
# A payload reader also reads past the protocol head (TOOL INFO / TOOL ERROR).
_HEAD_NOTES_RE = re.compile(r"^(?:\s*(?:TOOL (?:INFO|ERROR):\n|" + HEAD_NOTE + "))+")


def parse_text(text: str) -> tuple[Any, bool, str]:
    """``(data, cut, head)`` of a result as the model received it, the
    toolbox's and the loop's head notes taken off: a whole JSON text is its
    data; a JSON text cut by the toolbox is its head read up to the cut,
    each list keeping only its whole elements (a string the cut fell in is
    left out, so a cut ``10\\.0\\.0\\.15`` never reads as ``10\\.0\\.0\\.1``);
    any other text is None. ``head`` is the text before the cut."""
    s = _HEAD_NOTES_RE.sub("", str(text or "")).strip()
    m = CUT_MARK_RE.search(s)
    head = s[:m.start()] if m else s
    if head[:1] not in ("{", "["):
        return None, bool(m), head
    if not m:
        try:
            return json.JSONDecoder().raw_decode(head)[0], False, head
        except ValueError:
            return None, False, head
    try:
        from pydantic_core import from_json
        return from_json(head, allow_partial=True), True, head
    except Exception:  # noqa: BLE001 - no JSON up to the cut
        return None, True, head


def records_of_text(text: str) -> Optional[list]:
    """The records a result the model received as text shows: every record
    of a whole JSON text's row list (shown_records); of a JSON text the
    toolbox cut, the whole records before the cut and the one the cut fell
    in as its text (core.indicators.CutRow), the latter only when the list
    open at the cut is the row list (a cut inside the term counts or the
    absence lists is no record), the tail after the cut not read; of any
    other text its lines, head and tail. A JSON text is never read as
    lines. None for a JSON result that holds no row list."""
    data, cut, head = parse_text(text)
    s = _HEAD_NOTES_RE.sub("", str(text or "")).strip()
    if head[:1] not in ("{", "["):
        return [ln for ln in CUT_MARK_RE.sub("\n", s).splitlines() if ln.strip()]
    if not cut:
        return shown_records(data, None)
    from core.indicators import _cut_json
    whole, tail = _cut_json(head)
    rows = shown_records(whole, None)
    if rows is None:
        return None
    key = None if isinstance(whole, list) else next(k for k in ROW_LIST_KEYS if isinstance(whole.get(k), list))
    if tail and (key is None or next(reversed(whole)) == key):
        rows.extend(tail)
    return rows


def source_of(arguments: dict, data: Any) -> str:
    """The file a call's rows come from, in the one spelling row_keys uses."""
    return _source(arguments or {}, data if isinstance(data, dict) else {})


def from_text(tool: str, arguments: dict, text: str) -> list[str]:
    """The row identities of a result the model received as text: every
    row of a whole JSON object; none of a cut or plain text."""
    s = str(text or "").strip()
    if not s.startswith("{"):
        return []
    try:
        data = json.loads(s)
    except ValueError:
        return []
    return row_keys(tool, arguments, data)

"""When a finding's citation supports it - one answer for every reader.

The record-time advisory (tools.misc), the report gate (tools.reasoning)
and the duplicate guard that decides whether a re-record is a repair all
ask the same question of a finding and the calls it cites, so they ask it
here. Trace entries are immutable: the only way a recorded finding's
citations can change is a re-record, so every reader of a citation must
agree on what "supports" means or a finding is accepted by one and then
blocked by another with no way back.

A positive claim is supported when the cited evidence shows an identifier
the claim rests on (core.evidence_resolver anchors: a date, an address, an
account, a file, an event id). Only what a forensic tool produced counts as
the cited evidence: a call carrying the analyst's own words - the finding's
own record call, a reasoning step, a claim snapshot - restates the claim and
would let it support itself (core.forensic_citation.own_words_entry), and an
outside lookup echoes the value it was asked about, so it never shows that
the value was present (core.forensic_citation.citation_class).

An absence claim rests on the search that would have found what it says is
missing, and its identifiers are exactly what that search did not print.
Demanding them in the output refuses every well-founded negative by
construction. So an absence claim is supported when a cited evidence call
is that search: one the analyst saw whole (universal_from_truncated's
notion of a complete view) and over what the claim is about - the sources
its category requires when it falls in a gated category
(tools._gates._manifests), otherwise a call that shares the claim's scope:
an identifier it names (a date, an address, an event id, a host) or an
artifact it or its supporting evidence names. A claim that names nothing
checkable takes any cited complete evidence call. An absence claim whose
cited calls are all cut short, or carry no evidence output at all, is
unsupported: "we looked" has to point at a look that could have found it.
A claim of either kind whose cited searches left no recorded output cannot
be judged and is not flagged.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import textwrap
import unicodedata
from typing import Any, Optional

from core.evidence_index import MARKER_END, MONTH_NAME
from core.indicators import SPILL_READ_CHARS  # noqa: F401  (the one reader's reach; kept for importers)

from ._manifests import absence_grounding, searches_of


def _rows_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_CITATION_ROWS")


def _wiring_on() -> bool:
    """Lineage by wiring needs the row test: forced off when ROWS is off."""
    from core.envfile import env_flag
    return _rows_on() and env_flag("ATLAS_LINEAGE_WIRING")


def _disclosure_on() -> bool:
    """The report-time check as disclosure, effective only with the wiring:
    the lowering never goes without its replacement."""
    from core.envfile import env_flag
    return _wiring_on() and env_flag("ATLAS_CITATION_DISCLOSURE")


def call_output_text(entry: dict) -> str:
    """What a recorded tool call printed, read with the program's one
    echo-free reader (core.indicators.printed_text): never the command line,
    which is the analyst's own text, and never the request a search tool
    echoes back."""
    from core.indicators import printed_text
    return printed_text(entry)


def has_output(entry: dict) -> bool:
    return bool(entry.get("stdout_excerpt") or entry.get("stdout_file"))


def evidence_calls(entries) -> list[dict]:
    """The tool calls among ``entries`` whose output is evidence: neither
    the run's own words nor an outside lookup, whose output echoes the
    value it was asked about (core.forensic_citation.citation_class). A
    lookup grounds what a provider says, which the external-knowledge gate
    judges; that a value was present is shown only by evidence."""
    from core.forensic_citation import citation_class
    return [e for e in entries
            if isinstance(e, dict) and e.get("type") == "tool_call"
            and citation_class(e) == "evidence"]


def cited_ids(finding: dict) -> list[int]:
    """Every call a finding rests on: its lineage, its linked call and, with
    the wiring on, the calls Atlas located beside them."""
    out: list[int] = []
    located = list(finding.get("located_call_ids") or []) if _wiring_on() else []
    for c in list(finding.get("input_call_ids") or []) + [finding.get("linked_call_id")] + located:
        try:
            ci = int(c)
        except (TypeError, ValueError):
            continue
        if ci and ci not in out:
            out.append(ci)
    return out


def is_absence_claim(statement: str) -> bool:
    """A statement about all rows or about something being absent - the
    one grammar every gate on negatives reads (universal_from_truncated)."""
    from .universal_from_truncated import is_universal_or_negative
    return is_universal_or_negative(statement or "")


def complete_view(entry: dict) -> bool:
    """The analyst saw everything this call returned, and it ran."""
    from .universal_from_truncated import incomplete_reason
    return entry.get("success") is not False and not incomplete_reason(entry)


def absence_searches(statement: str, evidence: list[dict], *, tool_calls: list[dict],
                     supporting_evidence: str = "") -> list[dict]:
    """The calls among the cited ``evidence`` that ground ``statement`` as
    an absence claim: complete views that searched the sources its category
    requires, or - outside the gated categories - complete views that share
    the claim's scope (an identifier or an artifact the claim or its
    supporting evidence names; any complete view when it names none). Empty
    when the statement is not an absence claim."""
    if not is_absence_claim(statement):
        return []
    # A window read whose one cut is its window grounds the statement when
    # it shows every universal sentence of it whole (window_backs).
    from .universal_from_truncated import backs_all
    complete = [e for e in evidence if has_output(e) and (complete_view(e) or backs_all(e, statement or ""))]
    grounding = absence_grounding(statement, supporting_evidence, tool_calls)
    if grounding:
        return searches_of(grounding, complete, statement or "", _active_case_dir() or None)
    from core.entities import artifact_tokens
    from core.evidence_resolver import _claim_anchors, _shares_anchor
    from core.execution_log import searched_head
    from .lineage_relevance import entry_text
    described = artifact_tokens(f"{statement or ''} {supporting_evidence or ''}")
    anchors = _claim_anchors({"statement": statement or "",
                              "reasoning": supporting_evidence or ""})
    if not described and not anchors:
        return complete
    # A shared artifact name grants the search: the arguments count to the
    # head of their record, as in searches_of.
    return [e for e in complete
            if (described & artifact_tokens(entry_text(searched_head(e))))
            or _shares_anchor(call_output_text(e), anchors)]


# ── the row test: when a call shows a claim ──────────────────────────────
#
# One definition for every reader: a call shows a claim when it is evidence,
# it ran, and one of its printed rows holds a strong entity of the claim
# that is not merely what the call was asked to read and, when the claim
# states minute times, one of those times in the same row.

# A node id of the claim graph and an ATT&CK id are the run's own labels,
# never something a tool output shows.
_OWN_LABEL_RE = re.compile(r"(?i)^(?:[cnoh]\d{4,6}|f-\d{2,5}|t\d{4}(?:\.\d{3})?)$")
# An identifier-shaped word for the fallback: it starts with a letter and
# carries a hyphen, an underscore, a dot, a dollar sign or a digit
# ("Updater-Sync", "svc_backup", "setup.log", "ADMIN$", "x64dbg"); a plain
# capitalised word is prose, and a word plus a one- or two-digit suffix
# ("Win-10") is a version. Lexical shape, not case knowledge.
_NAME_WORD_RE = re.compile(r"^(?![A-Za-z]+-\d{1,2}$)[A-Za-z][\w.$\\-]*[-_.$\d]")
_CLOCK_RANGE_RE = re.compile(r"(\d{1,2}:\d{2}(?::\d{2})?)-(\d{1,2}:\d{2}(?::\d{2})?)")
_WORD_RE = re.compile(r"[A-Za-z0-9][\w.$\\-]{3,}")
_DATE_OR_CLOCK_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4}|\d{1,2}:\d{2}(?::\d{2})?)$")
# A US-ordered date and a clock in separate cells of one row (Plaso's l2tcsv
# date and time columns): each 24-hour clock of the row is paired with the
# date. A clock inside a longer run (the "42:07" of "1:42:07") is none, and
# a clock a 12-hour marker follows (after any blanks) is not the hour it
# writes: the shared
# reader (core.evidence_index.written_minutes) reads it beside its date.
# The marker refusal stands behind the end guard, so giving back the
# optional seconds cannot slip past it; a name that begins like a marker
# ("AM_Setup.exe") is no marker (MARKER_END, the shared reader's guard).
_US_DATE_RE = re.compile(r"\b(\d{2})/(\d{2})/(\d{4})\b")
_CLOCK_RE = re.compile(r"(?<![\d:])(\d{2}:\d{2})(?::\d{2})?(?![:\d])(?![ \t]*[ap](?:\.[ \t]?)?m" + MARKER_END + ")", re.I)
# The fixed English month abbreviations syslog writes (_yearless_re), not
# case knowledge.
_MONTH_ABBR = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
# The time an audit record starts with, as auditd writes it:
# "audit(<seconds>.<milliseconds>:<serial>)": a count like any other, which
# _COUNT_TOKEN_RE leaves out for the colon after it. Read from the claim's
# side with the counts (_claim_side).
_AUDIT_STAMP_RE = re.compile(r"\baudit\(([1-9]\d{9})\.\d{1,3}:\d+\)")
# A Unix time count standing alone in a text line or a string cell: ten or
# thirteen digits (core.table_rows.epoch_moment), a fraction allowed, not
# part of a word, a dotted or dashed run, a path or a clock (a SID part, a
# version, "seq n:m"). Read from the claim's side only (_claim_side): the
# count is never a time of its row, it only answers whether the row holds
# a minute the claim states.
_COUNT_TOKEN_RE = re.compile(r"(?<![\w.:/\\-])[1-9]\d{9}(?:\d{3})?(?:\.\d+)?(?![\w.:/\\-])")
# A field line of block output ("Key : value", "key = value", "Key:"): the
# key starts with a letter and the separator is followed by a space or the
# line's end, so a drive path, a URL, a clock and an address with a port
# are no field. Lexical shape, as PowerShell's Format-List, RegRipper and
# mail headers print a record.
_FIELD_RE = re.compile(r"\s*([a-z][a-z0-9 _./()#-]{0,47}?)\s*[:=](?:\s|$)")
# The table tools whose ``where`` items filter the rows they return.
_FILTER_TOOLS = ("table_table_query", "table_table_pivot")
_MAX_RECORDS = 8
# A Unix time count that is a whole value of a record the row prints as JSON:
# the value of a key or an element of a list, quoted or bare, spaces and a
# fraction allowed. The table view prints such a cell of its time column as
# its moment (core.table_rows.epoch_moment), so the row holds the minute the
# view printed. A digit run inside a longer value or a text line is never a
# count; the value's delimiter must stand outside every string of the row
# (an even number of quotes before it).
_EPOCH_VALUE_RE = re.compile(r'([:\[,])\s*("?)\s*([1-9]\d{9}(?:\d{3})?(?:\.\d+)?)\s*\2\s*(?=[,}\]])')
# An event id stands in an event-id position: after its cue word, as the
# value of an event-id key or element, or in Plaso's bracketed id column.
# A bare number equal to it (a process id, a record number) is not the
# event.
_EID_CONTEXT = (r"(?:\bevent[\W_]{0,3}(?:id|code)\b|\beid\b|<eventid\b[^>]*>|\"(?:event[_ ]?id|eid|eventidcode)\"\s*:\s*\"?)"
                r"[\W_]{0,8}{eid}\b|\[{eid}\s*/")
_KIND_OF = {"md5": "hash", "sha1": "hash", "sha256": "hash", "hex": "hash"}
_ROW_CACHE: dict[tuple[str, int], tuple] = {}
_ROW_CACHE_CHARS = [0]


def claim_terms(statement: str, hosts=(), *, host: str = "") -> dict[str, Any]:
    """What a row would have to show for ``statement``: its strong entities
    (checkable entities without hosts and times), its minute times, the
    case hosts it names (the claim's own host included) and, for the
    fallback, its identifier-shaped words. Without ``hosts`` the active
    case's hosts are read here, so every reader (citation_supports, locate,
    citation_status, the report's lines) judges host affinity alike."""
    from core.entities import checkable_entities
    from core.evidence_index import written_minutes
    hosts = list(hosts or ()) or _active_case_hosts()
    ents = checkable_entities(statement, hosts)
    strong = {e for e in ents if not e.startswith(("host:", "ts:"))}
    # A claim's time in any dated form a row can write it (the one reader
    # _row_times uses), held to its UTC minute: a stated offset converts, a
    # time without one stays as written.
    times = {utc for utc, _written in written_minutes(statement or "")}
    named = {e.split(":", 1)[1] for e in ents if e.startswith("host:")}
    if host:
        named.add(host)
    from core.evidence_resolver import _ANCHOR_STOP
    values = {e.split(":", 1)[1].lower() for e in strong}
    names = set()
    # A clock range is two times, not one word ("10:16-10:48").
    spaced = _CLOCK_RANGE_RE.sub(r"\1 to \2", statement or "")
    for w in _WORD_RE.findall(spaced):
        word = w.rstrip(".,;:")
        if (len(word) >= 4 and _NAME_WORD_RE.match(word) and word.lower() not in _ANCHOR_STOP
                and not _OWN_LABEL_RE.match(word) and not _DATE_OR_CLOCK_RE.match(word)
                and word.lower() not in values
                and not any(word.lower() == h.lower() for h in named)):
            names.add(word.lower())
    return {"strong": strong, "times": times, "hosts": named, "names": names, "one_host": _one_host(hosts),
            "case_hosts": tuple(sorted({str(h).lower() for h in hosts if h}))}


def _row_times(row: str) -> set[str]:
    """The minutes a row states, as "YYYY-MM-DD HH:MM": every dated form
    the index and the claim's side read (core.evidence_index.written_minutes,
    all of _TIME_FORMS but the yearless one), the minute as written and,
    when the row prints an offset, its UTC minute too; a US-ordered date
    with a 24-hour clock elsewhere in the row; and the UTC minute of a Unix
    time count that is a whole value of a JSON record (_EPOCH_VALUE_RE) or
    a whole line of a walked record."""
    from core.evidence_index import written_minutes
    from core.table_rows import epoch_moment
    out = {minute for pair in written_minutes(row) for minute in pair}
    if row.lstrip()[:1] in ("{", "[") and row.rstrip()[-1:] in ("}", "]"):
        for m in _EPOCH_VALUE_RE.finditer(row):
            moment = epoch_moment(m.group(3)) if row.count('"', 0, m.start(1)) % 2 == 0 else ""
            if moment:
                out.add(moment[:16].replace("T", " "))
    if "\n" in row:
        # A record holding an escape (a backslash, a quote, a newline) comes
        # decoded and walked (core.entities.scan_text): each key and scalar
        # on a line of its own, so a whole value is a whole line. A JSON row
        # never holds a raw newline, so the two readings never overlap.
        out |= {m[:16].replace("T", " ") for m in map(epoch_moment, row.split("\n")) if m}
    dates = _US_DATE_RE.findall(row)
    if dates:
        clocks = _CLOCK_RE.findall(row)
        for mm, dd, yyyy in dates:
            out |= {f"{yyyy}-{mm}-{dd} {c}" for c in clocks}
    return out


_MINUTE_RE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}")
_YEARLESS: dict[str, Optional[re.Pattern]] = {}


def _yearless_re(minute: str) -> Optional[re.Pattern]:
    """The syslog form of a stated minute ("May 17 13:42:01"): the month's
    three letters, day and clock on one line, no year; a line that goes on
    with a year is another form (asctime), read by _row_times. Read as the
    index reads it (core.evidence_index._TIME_FORMS), so a word that begins
    like a month ("marked 17 13:42") is none."""
    if minute not in _YEARLESS:
        if len(_YEARLESS) > 4096:
            _YEARLESS.clear()
        ok = _MINUTE_RE.fullmatch(minute) and 1 <= int(minute[5:7]) <= 12
        _YEARLESS[minute] = re.compile(
            rf"(?<![a-z]){_MONTH_ABBR[int(minute[5:7]) - 1]}[ \t]+0?{int(minute[8:10])}[ \t]+{minute[11:16]}"
            r"(?::\d{2})?(?![:\d])(?![ \t]+\d{4}\b)") if ok else None
    return _YEARLESS[minute]


def _claim_side(times, row: str) -> tuple[set[str], set[str]]:
    """``(written, counted)``: the minutes of ``times`` (the claim's) a row
    states in a form only the claim can complete. Written: syslog's yearless
    date, the year taken from the claim (ceiling: another year's line with
    that month, day and clock reads as the claim's). Counted: a Unix time
    count standing alone in the row (_COUNT_TOKEN_RE) or an audit record's
    stamp (_AUDIT_STAMP_RE) whose UTC moment falls in a stated minute. Neither is a time of the row: no row borrows
    it, and a count is a sighting only in a record that holds another value
    of the claim (a byte offset or a size can fall in any minute)."""
    if not times or not row:
        return set(), set()
    written = {t for t in times if (rx := _yearless_re(t)) is not None and rx.search(row)}
    counted: set[str] = set()
    if any(ch.isdigit() for ch in row):
        from core.table_rows import epoch_moment
        for count in (*(m.group(0) for m in _COUNT_TOKEN_RE.finditer(row)),
                      *(m.group(1) for m in _AUDIT_STAMP_RE.finditer(row))):
            minute = epoch_moment(count)[:16].replace("T", " ")
            if minute in times:
                counted.add(minute)
    return written, counted


def _one_host(hosts) -> bool:
    """Whether the case holds one host, so a row of its evidence needs no
    host label to belong to it. Two or more labels are never one. Else the
    machines among the active case's delivered items decide
    (core.evidence_items.machine_hosts: disk and memory images, and trees
    whose unit holds a collected Windows installation; a tree above a
    folder per host is a machine per folder). A label binds when
    a links row of that label names a delivered item, or such a folder of
    one, by its path (core.evidence_links.path_label; a label spelled in a
    path does not bind). A single label that binds nothing (no path, a path outside the
    case, a misspelt one) is taken as the one machine: one when the
    machines form at most one unit (a memory image lying directly in
    evidence/ joins). Otherwise the label, the hosts the machines resolve
    to and each unit no host names are counted: one name is one host; with
    none, one machine is (a single loose memory image). Without a case, an
    item table or a machine left after the handling stop withholds items,
    the earlier rule holds: one label, else one container unit in the
    coverage ledger.

    The verdict is case-wide: on False every name+time claim needs its host
    in the row or in the cited call's provenance (call_records' host_ok),
    the labelled host's own reads included. Limits: a folder of another
    host that holds no machine (exports, event logs), a collected tree of
    another system (no Windows/System32/config), an archive of another
    machine (extracted or not) and a loose memory image join the one host,
    as in derive_hosts. The work order hands a hostless read to the one
    label (work_order._only_host), while this test refuses a name+time
    claim on an unlinked machine's rows: right for another host's tree, a
    false refusal when the tree is the labelled host's own triage. The root
    is core.evidence_links.sync_evidence_links: once the brief names a host
    nothing is derived, so an uncovered machine has no label anywhere and
    its unit counts as a host of its own. So evidence sorted by type with
    only the image linked by its own path (disk/<host>.E01 linked,
    memory/<host>.mem not) reads as two hosts: a name+time claim on the
    memory rows records at LIKELY unless its row or provenance names the
    host."""
    labels = {str(h).casefold() for h in hosts or () if h}
    if len(labels) > 1:
        return False
    containers, view = _ledger_view(_active_case_dir())
    if view is None:
        return len(labels) == 1 if labels else containers == 1
    if labels and not labels & view.bound:
        return len(set(view.units)) <= 1 if view.units else view.loose <= 1
    named = labels | {h.casefold() for h in view.resolved} | {u.casefold() for u in view.hostless}
    if len(named) > 1:
        return False
    return bool(named) or view.loose == 1


_VIEWS: dict[str, tuple[tuple[int, int, int], int, Any]] = {}


def _ledger_view(case_dir: str) -> tuple[int, Any]:
    """``(container units of the coverage ledger, its machine view)`` for
    _one_host, read once per version of the ledger, the links file and the
    handling stop; ``(0, None)`` without a case or a ledger."""
    if not case_dir:
        return 0, None
    from core.coverage_ledger import CONTAINER_KIND, ledger_path, load_ledger
    from core.evidence_links import links_path
    path = ledger_path(case_dir)
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        return 0, None

    def mtime(p) -> int:
        try:
            return p.stat().st_mtime_ns
        except OSError:
            return 0
    try:
        from core.handling_stop import stop_path
        stop = mtime(stop_path(case_dir))
    except Exception:  # noqa: BLE001
        stop = 0
    key = (stamp, mtime(links_path(case_dir)), stop)
    hit = _VIEWS.get(str(path))
    if hit and hit[0] == key:
        return hit[1], hit[2]
    ledger = load_ledger(case_dir)
    units = ledger.get("units") or {}
    n = sum(1 for u in units.values() if isinstance(u, dict) and u.get("kind") == CONTAINER_KIND)
    try:
        from core.evidence_items import machine_hosts
        view = machine_hosts(case_dir, ledger)
    except Exception:  # noqa: BLE001 - an unreadable layout keeps the container rule
        view = None
    _VIEWS[str(path)] = (key, n, view)
    return n, view


def _entity_in_row(entity: str, row: str, eid_columns=None) -> bool:
    kind, _, value = entity.partition(":")
    if kind == "eid":
        # An event id stands in an event-id position in the row, or in the
        # column a table's header names as its event-id field.
        if re.search(_EID_CONTEXT.replace("{eid}", re.escape(value)), row) is not None:
            return True
        return eid_columns is not None and _eid_in_columns(value, row, eid_columns)
    from core.indicators import _found
    if kind in ("account", "email"):
        return _account_in_row(value, row)
    return _found(_KIND_OF.get(kind, kind), value, row)


def _account_in_row(value: str, row: str) -> bool:
    """DOMAIN\\user, domain.tld\\user and user@domain.tld are one account,
    whichever form the claim and the row use: the row must hold the user in
    one of those three forms, under a domain whose first label is the
    claim's. A bare user name is not an account sighting (it is also a
    profile path segment or a service name), and "Users\\jane.doe" is a
    profile path, not the account CORP\\jane.doe."""
    value = value.lower()
    if "@" in value:
        user, _, domain = value.partition("@")
    else:
        domain, _, user = value.replace("\\", "/").rpartition("/")
    label = domain.split(".")[0]
    if not user or not label:
        return False
    u, d = re.escape(user), re.escape(label)
    slashed = rf"(?<![a-z0-9._-]){d}(?:\.[a-z0-9-]+)*(?:\\{{1,2}}|/){u}(?![a-z0-9-])"
    at_form = rf"(?<![a-z0-9._-]){u}@{d}(?:\.[a-z0-9-]+)*(?![a-z0-9-])"
    return re.search(slashed, row) is not None or re.search(at_form, row) is not None


def _name_in(name: str, text: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])", text) is not None


def _lines_show(terms: dict[str, Any], lines, *, exclude=(), stated=None, borrow=None,
                host_ok: bool = False) -> dict[str, Any] | None:
    """Whether one record shows the claim's terms: the strong entities it
    holds (those in ``exclude``, the files the call was asked to read, do
    not count) and, when the claim states minute times, one of them. Without
    a strong entity, the fallback: an identifier-shaped name of the claim
    with one of its times, and the claim's host in the record unless the
    case holds one host (_one_host) or the record is known to be that
    host's (``host_ok``: the call read only hosts the claim names, or a
    trace search's hit of such a host). ``lines`` are the record's printed
    lines, each ``(lower-cased text, its event-id columns)``: one row, or
    the lines of a block (_View.blocks). Every test reads one line at a
    time, so a value never matches across a line break. ``stated`` gives
    the minutes the record's lines state (_row_times) and ``borrow`` those
    of the row printed after a one-row record, read only when the record
    states none (_View.lends; the hit then says ``borrowed``). Known limit:
    in a table of one record per row, a row without a time borrows the next
    record's; the evaluator reads the whole call (cited_output). The minutes
    the claim's side completes (_claim_side) count for the record's own
    lines only."""
    found = {e for e in terms["strong"] if e not in exclude and any(_entity_in_row(e, t, c) for t, c in lines)}
    names: set[str] = set()
    if not found:
        if terms["strong"] or not (terms["names"] and terms["times"] and terms["hosts"]):
            return None
        names = {n for n in terms["names"] if any(_name_in(n, t) for t, _c in lines)}
        if not names:
            return None
        from core.forensic_citation import host_mentioned
        if not (host_ok or terms.get("one_host")
                or any(host_mentioned(h, t) for h in terms["hosts"] for t, _c in lines)):
            return None
    times: set[str] = set()
    lent = False
    if terms["times"]:
        own = set(stated()) if stated is not None else set().union(*(_row_times(t) for t, _c in lines))
        if not own and borrow is not None:
            own = set(borrow())
            lent = bool(terms["times"] & own)
        times = terms["times"] & own
        for t, _c in lines:
            written, counted = _claim_side(terms["times"], t)
            times |= written | counted
        if not times:
            return None
    return {"strong": found, "times": times, **({"names": names} if names else {}),
            **({"borrowed": True} if lent else {})}


_SEEN = ("cited", "trace")


def _holds(value: str, i: int, view: "_View", excluded=(), qmap=None, anchors=(), terms=None) -> bool:
    """Whether row ``i`` of a call holds one value of a claim: an entity by
    its type's rule (also as the cell the call's filter fixed, _where_line),
    a minute as the row states it or as the claim's side completes a
    yearless date, a name as a whole word, a quotation by quote_rows'
    ``qmap``. A Unix time count holds a minute only when its record (the row
    or its block) holds one of ``anchors``, the claim's other values."""
    kind, _, text = value.partition(":")
    row = view.rows[i]
    if kind == "ts":
        if text in view.times(i):
            return True
        written, counted = _claim_side({text}, row)
        if written:
            return True
        return bool(counted) and any(_holds(a, j, view, excluded, qmap) for j in view.record_of(i, terms)
                                     for a in anchors if not a.startswith("ts:"))
    if kind == "name":
        return _name_in(text, row)
    if kind == "quote":
        return i in (qmap or {}).get(text, ())
    if value in excluded:
        return False
    return _entity_in_row(value, row, view.eid.get(i)) or bool(view.where and _entity_in_row(value, view.where))


def _sightings(terms: dict[str, Any], values: list[str], tool_calls: list[dict], *, case_dir=None,
               cited=()) -> dict[str, dict[str, Any]]:
    """Where the trace's evidence output holds each of ``values``, each on
    its own: ``{value: {"state", "call", "row"}}``. A row counts under
    call_shows' host rule: a call that read another host's evidence, or a
    trace search's hit of another host, is no sighting, and a value held
    only there is "other_host" (with that host). A value no row holds that
    an eligible call was asked for (core.indicators.request_strings: a
    pattern, a filter; not the file it read) is "request"; any other is
    "nowhere". A sighting is "cited" in one of the
    ``cited`` calls, which are read first, else "trace"."""
    from core.indicators import request_strings
    named = {h.lower() for h in terms["hosts"]}
    own = {int(e.get("call_id") or 0) for e in cited if isinstance(e, dict)}
    out: dict[str, dict[str, Any]] = {}
    left = list(dict.fromkeys(values))
    away: dict[str, dict[str, Any]] = {}
    asked: dict[str, int] = {}
    quotes = [v.partition(":")[2] for v in left if v.startswith("quote:")]
    calls = [e for e in evidence_calls(tool_calls) if e.get("success") is not False and has_output(e)]
    for entry in sorted(calls, key=lambda e: int(e.get("call_id") or 0) not in own):
        if not left:
            break
        cid = int(entry.get("call_id") or 0)
        excluded, hosts = _read_paths(entry, case_dir)
        foreign = bool(named and hosts and not (named & hosts))
        view = _view(entry)
        qmap = quote_rows(quotes, view.rows) if quotes else None
        for i in range(len(view.rows)):
            hit = [v for v in left if _holds(v, i, view, excluded, qmap, values, terms)]
            if not hit:
                continue
            row_host = view.hosts[i] if view.hosts else ""
            if foreign or (named and row_host and row_host.lower() not in named):
                for v in hit:
                    away.setdefault(v, {"call": cid, "row": i, "host": row_host or ", ".join(sorted(hosts))})
                continue
            for v in hit:
                out[v] = {"state": "cited" if cid in own else "trace", "call": cid, "row": i}
                left.remove(v)
            if not left:
                break
        if not foreign and left:
            request = request_strings(entry)
            for v in left:
                text = v.partition(":")[2].lower()
                # (A file the call read is its source, not a value it was asked for.)
                if (v not in asked and v not in excluded and not v.startswith("ts:") and len(text) >= 3
                        and any(text in r for r in request)):
                    asked[v] = cid
    for v in left:
        out[v] = ({"state": "other_host", **away[v]} if v in away
                  else {"state": "request", "call": asked[v]} if v in asked else {"state": "nowhere"})
    return out


def claim_values(statement: str, terms: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Every value of a statement a row can be asked for, typed as _holds
    reads them, in two groups: ``typed``, what the row test binds a record
    by (its strong entities and minute times), and ``said``, what it names
    besides (its identifier-shaped names and its quotations): what a call
    cited for a file's content prints of it. A name that contains a
    strong entity's text is that entity, not a second value: the entity
    spelled another way (an account with a backslash, a path that ends in
    the file). Limit: containment also drops a longer name of its own (a
    file's name with a further extension), which is then not looked for
    apart from the entity."""
    spelled = [e.split(":", 1)[1].lower().replace("\\", "/") for e in terms["strong"]]
    typed = sorted(terms["strong"]) + [f"ts:{t}" for t in sorted(terms["times"])]
    said = [f"name:{n}" for n in sorted(terms["names"]) if not any(s in n.replace("\\", "/") for s in spelled)]
    return typed, said + [f"quote:{q}" for q in quoted_values(statement)]


def rows_holding(values: list[str], entry: dict, *, terms: dict[str, Any], case_dir=None) -> dict[str, Any]:
    """Which rows of one call hold which of ``values`` (claim_values), each
    by _holds, the one test a sighting of the citation status is read by:
    ``{"rows": {row index: [values]}, "read": [values]}``, the rows in the
    output's order. ``read`` are the values naming a file the call was
    asked to read (_read_paths): its source, which no row of it holds. A
    reader that lists or counts a call's rows for a claim (the report's
    evidence block) asks here and keeps no second test of its own."""
    excluded, _hosts = _read_paths(entry, case_dir)
    view = _view(entry)
    quotes = [v.partition(":")[2] for v in values if v.startswith("quote:")]
    qmap = quote_rows(quotes, view.rows) if quotes else None
    rows: dict[int, list[str]] = {}
    for i in range(len(view.rows)):
        hit = [v for v in values if _holds(v, i, view, excluded, qmap, values, terms)]
        if hit:
            rows[i] = hit
    return {"rows": rows, "read": [v for v in values if v in excluded]}


# The auxiliaries a negation stands behind, English function words: be and
# have, and do-support and the modals with their negated forms.
_KEY_BE = r"(?:is|are|was|were|has|have|had)"
_KEY_DO = r"(?:do|does|did|can|could|will|would|should|may|might|must)"
_KEY_NEG = rf"(?:{_KEY_DO}(?:\s+not|n['’]t)|cannot|can['’]t|won['’]t)"
# A clause of a sentence, for key_values: split at a comma, a colon, a
# semicolon, before a contrasting or relative word, and before "and"/"yet"
# when a negation follows it at once: an absence word ("X sent Y and no row
# shows the volume") or a negated auxiliary, whose subject is the one before
# the "and" ("X sent Y and was never seen again", "and has not been seen",
# "and could not be found"). Such a member is a clause of its own, so a
# value asserted beside a denial or a hedge keeps its side ("upd.exe sent
# data.7z, which cannot be confirmed" asserts it). Not at any other "and" or
# "or" (those end or keep a denial's span, _key_spans; "X and Y are not
# shown" is one clause; a bare "and not" joins two objects), and never at
# "so far", the adverb ("no row read so far ties X to Y"). The mark it split
# at is kept (the group): a colon after a negated head opens that head's
# list (_key_pieces).
_KEY_CONTRAST = r"(?:but|so(?!\s+far\b)|which|while|whereas|although|though)"
_KEY_CLAUSE_RE = re.compile(
    rf"(?i)([,;:])\s+|\s+(?={_KEY_CONTRAST}\s"
    rf"|(?:and|yet)\s+(?:no|none|never|{_KEY_NEG}|(?:{_KEY_BE}|{_KEY_DO})\s+(?:not|no|never))\b)")
# A verb of negative polarity: negated, it states its object as possible
# ("the rows do not rule out that X was sent", "X cannot be excluded"), so
# its negation denies nothing. English vocabulary, no knowledge of a case.
# Read where it stands right behind the negation, up to three words between
# ("cannot be entirely ruled out"), never across "or" ("cannot be confirmed
# or excluded" parks the question: a denial). Limit: another verb of the
# kind (negate, eliminate) is read as a plain denial.
_KEY_FLIP = r"(?:rul(?:e|es|ed|ing)\s+out|exclud\w+|refut\w+|contradict\w*|disprov\w+|preclud\w+)"
_KEY_FLIP_RE = re.compile(rf"(?i)\b{_KEY_FLIP}\b")
_KEY_FLIP_AT = rf"(?:\s+(?!(?:or|nor)\b)\w+){{0,3}}?\s+{_KEY_FLIP}\b"
_KEY_FLIP_AT_RE = re.compile(rf"(?i){_KEY_FLIP_AT}")
_KEY_ABSENT_FLIP_RE = re.compile(rf"(?i)\b(?:no|none|never|not){_KEY_FLIP_AT}")
# "isn't", "wasn't", "hasn't": written out, the form both grammars read.
_KEY_CONTRACTION_RE = re.compile(rf"(?i)\b({_KEY_BE})n['’]t\b")
# Inside a clause a negation denies only the span it governs (_key_spans);
# every value outside one stays asserted. English grammar by its function
# words, the forms the absence grammar has no word for: a negated auxiliary
# (do-support or a modal) governs what follows it whatever the verb ("do
# not show X", "does not establish that X was sent", "cannot show whether
# X left"), "neither" its subject too ("neither X nor Y appears"). No list
# of verbs: a correction says what its rows do not show, prove, establish,
# record or link in whichever word it has.
_KEY_NEG_RE = re.compile(rf"(?i)\b{_KEY_NEG}\b|\bneither\b")
# A clause that opens with "not" or "nor", also behind the contrasting word
# it was split before ("but not X"): the rest of it is denied (_key_spans).
_KEY_LEAD_RE = re.compile(rf"(?i)\s*(?:{_KEY_CONTRAST}\s+)?(not|nor)\b")
# "X does not appear in the rows" governs its subject ("appear to" never:
# "upd.exe does not appear to be signed" denies no upd.exe).
_KEY_NOT_IN_RE = re.compile(r"(?i)\b(?:do|does|did)(?:\s+not|n['’]t)\s+appear\s+(?:in|on|among|within|anywhere)\b")
# A governed object ends at "and", "yet" or a word that takes the fact as
# given ("do not show when / who upd.exe sent X" says X was sent); "that",
# "whether", "if", "or" and "nor" stay inside it. A governed subject starts
# at the clause's start or after its last "and"/"yet".
_KEY_END = r"(?:and|yet|when|where|how|why|who|whom|whose|what|before|after|until|since|because|once)"
_KEY_OBJECT_END_RE = re.compile(rf"(?i)\s{_KEY_END}\b")
_KEY_JOIN_RE = re.compile(r"(?i)\s(?:and|yet)\s")
# A hedge opens its object by "that"/"whether"/"if", right after it or after
# a source phrase of up to four words ("is not established from these rows
# that ..."); a longer source phrase leaves the object asserted.
_KEY_OPEN_RE = re.compile(r"(?i)\s+(?:(?:from|by|in|on)\s+(?:\S+\s+){0,3}?)?(?:that|whether|if)\b")
# A negation's scope runs over the coordinated list its object opens: the
# clauses behind it, comma by comma, up to the one that "or"/"nor" closes
# the list in ("do not show any archive, X, or a transfer"; "no row shows
# X, Y or Z"). A member is one word: with no word classes to read, only
# that is too short to be a statement of its own ("do not show the volume,
# upd.exe sent X, or a copy" lists nothing). No "or"/"nor", no list: a
# comma then parts two statements, and "and" joins a statement as readily
# as a member. A finite auxiliary (be, have, do, a modal) in the closing
# clause makes it a statement about the members ("X or part of it was
# sent"), no list either.
_KEY_OR_RE = re.compile(r"(?i)\b(?:or|nor)\b")
_KEY_MEMBER_STOP_RE = re.compile(rf"(?i)\s*(?:{_KEY_CONTRAST}|{_KEY_END})\b")
_KEY_FINITE_RE = re.compile(rf"(?i)\b(?:{_KEY_BE}|{_KEY_DO})\b")
# A hyphenated word no naming scheme forms and English prose does, so the
# key asks no row for it: an all-capital first part joined to lower-case
# words ("HTTPS-session", "TLS-encrypted"), or lower-case words joined
# through an English joining word ("command-and-control",
# "process-to-external-address"). Every other hyphenated word stays an
# identifier, two plain lower-case words too ("svc-backup", "ssh-keygen":
# the shape of accounts and tools), so "last-run" or "well-known" is asked
# of a row as well (fails closed). Limit: a name of one of the two prose
# shapes ("IT-admin", a task "sync-to-cloud") is not asked for.
_KEY_COMPOUND_RE = re.compile(
    r"[A-Z]{2,}(?:-[a-z]+)+|[A-Za-z]+(?:-[a-z]+)*-(?:to|and|of|the|in|on|off|by|for|with|or)(?:-[a-z]+)+")


def _key_spans(clause: str, first: bool, hedge: re.Pattern, head: bool = False) -> list[tuple[str, bool]]:
    """A clause of key_values cut into ``(text, denied)`` pieces. Denied:
    the object of a negated auxiliary and the clause of "neither" from that
    word on (_KEY_NEG_RE), the subject of "does not appear in" and of the
    hedge ("the exfiltration of X is not established"; a hedge followed by
    "that"/"whether"/"if" its object too), and the rest of a clause that
    opens with "nor", or with "not" when it is not the sentence's first
    ("the rows show a connection, not a transfer of X"; "Not long after
    that it sent X" asserts X) or is a ``head`` (it ends at a colon: "Not
    shown by these rows: X"). A negation of a verb of negative polarity
    (_KEY_FLIP) governs no span: its object is stated as possible."""
    def obj(at: int) -> int:
        m = _KEY_OBJECT_END_RE.search(clause, at)
        return m.start() if m else len(clause)

    def subj(at: int) -> int:
        return max([m.end() for m in _KEY_JOIN_RE.finditer(clause, 0, at)], default=0)

    spans = [(m.start() if m.group(0).lower() == "neither" else m.end(), obj(m.end()))
             for m in _KEY_NEG_RE.finditer(clause) if not _KEY_FLIP_AT_RE.match(clause, m.end())]
    spans += [(subj(m.start()), m.start()) for m in _KEY_NOT_IN_RE.finditer(clause)]
    for m in hedge.finditer(clause):
        # "cannot be ruled out": every participle of the hedge flips; "confirmed or excluded" stays a hedge.
        if all(_KEY_FLIP_RE.search(p) for p in re.split(r"(?i)\s(?:or|nor)\s", m.group(0))):
            continue
        spans.append((subj(m.start()), m.start()))
        if _KEY_OPEN_RE.match(clause, m.end()):
            spans.append((m.end(), obj(m.end())))
    lead = _KEY_LEAD_RE.match(clause)
    if lead and (not first or head or lead.group(1).lower() == "nor") and not _KEY_FLIP_AT_RE.match(clause, lead.end()):
        spans.append((lead.end(), obj(lead.end())))
    mask = [False] * len(clause)
    for s, e in spans:
        mask[s:e] = [True] * max(0, e - s)
    pieces: list[tuple[str, bool]] = []
    for ch, deny in zip(clause, mask):
        if pieces and pieces[-1][1] == deny:
            pieces[-1] = (pieces[-1][0] + ch, deny)
        else:
            pieces.append((ch, deny))
    return pieces


def _denies(text: str) -> bool:
    """The absence grammar's negative half over the analyst's own words
    (universal_from_truncated: "no", "none", "never", "not ... found", "is
    not"). Its universal half denies nothing: "only upd.exe sent X" and
    "every run sent X" state X."""
    from .universal_from_truncated import _P_ABSENCE_RE, analysts_words
    return bool(_P_ABSENCE_RE.search(analysts_words(text)))


def _list_close(parts: list, i: int) -> int:
    """The index in ``parts`` (_KEY_CLAUSE_RE's split) of the clause that
    closes the coordinated list running on behind clause ``i``: the first
    clause behind it that holds "or"/"nor" in front of any word that ends
    an object, with at most one word before that "or"/"nor" and no finite
    auxiliary up to the object's end; every clause before it a member of
    one word, parted by a comma (_KEY_MEMBER_STOP_RE); and behind it the
    sentence's end, a semicolon or colon, or a clause that a contrasting
    or joining word opens (a bare clause behind the list is its predicate:
    "..., X, or part of it, was sent"). 0 when the commas behind clause
    ``i`` close no list."""
    j = i + 2
    while (j < len(parts) and parts[j - 1] == "," and not _KEY_MEMBER_STOP_RE.match(parts[j])
           and not _KEY_FLIP_RE.search(parts[j])):
        end = _KEY_OBJECT_END_RE.search(parts[j])
        span = parts[j][:end.start()] if end else parts[j]
        close = _KEY_OR_RE.search(span)
        if close:
            behind = parts[j + 2] if j + 2 < len(parts) and parts[j + 1] == "," else ""
            if (len(span[:close.start()].split()) > 1 or _KEY_FINITE_RE.search(span)
                    or behind.strip() and not _KEY_MEMBER_STOP_RE.match(behind)):
                break
            return j
        if len(parts[j].split()) != 1:
            break
        j += 2
    return 0


def _key_pieces(sentence: str, hedge: re.Pattern) -> list[tuple[str, bool]]:
    """A sentence as ``(text, denied)`` pieces: its clauses (_KEY_CLAUSE_RE),
    one that holds an absence word (_denies) denied whole, unless that word
    negates a verb of negative polarity ("no row rules out that X was
    sent"), every other one cut by _key_spans: "X sent Y, though no row
    shows the volume" denies no Y. Absence words that lie across a comma
    flag no clause and deny nothing ("X sent Y, not via the proxy, as
    recorded at 10:05" states Y). A
    clause that opens with "not" and ends at a colon is the head of a list:
    the clauses after the colon are what it denies, comma by comma, up to a
    semicolon or a contrasting word ("Not shown by these rows: X, its
    creation, or any transfer of it"). A clause that ends inside a
    negation's scope (its last piece denied; a clause denied whole only
    when no word in it ends an object) hands that scope to the coordinated
    list behind it (_list_close): each one-word member is denied, in the
    closing clause the word before its "or"/"nor" and a single word behind
    it; more than a word behind it is a phrase read as any clause ("or
    upd.exe sent X" states X, "or any archive named X" too: fails closed).
    The list is closed once ("do not show any archive, X, or a transfer of
    it" denies X; "do not show the volume, X was sent" and "..., and X was
    sent" deny no X)."""
    absent = _denies(sentence)
    parts = _KEY_CLAUSE_RE.split(sentence)      # clause, mark, clause, ...; the mark None where no punctuation split
    pieces: list[tuple[str, bool]] = []
    seen = listed = False
    until = 0                                   # the clause that closes the list a negation's scope runs over

    def read(clause: str, first: bool, head: bool = False) -> list[tuple[str, bool]]:
        if absent and not head and _denies(clause) and not _KEY_ABSENT_FLIP_RE.search(clause):
            return [(clause, True)]
        return _key_spans(clause, first, hedge, head)

    for i in range(0, len(parts), 2):
        clause = parts[i]
        if not clause.strip():
            continue
        listed = listed and parts[i - 1] in (":", ",") and not re.match(rf"(?i)\s*{_KEY_CONTRAST}\s", clause)
        if listed:
            pieces.append((clause, True))
        elif 0 < i <= until:
            end = _KEY_OBJECT_END_RE.search(clause)
            span = clause[:end.start()] if end else clause
            close = _KEY_OR_RE.search(span) if i == until else None
            # The phrase is read from its "or"/"nor" on: a "nor" denies it as it does at any clause's start.
            cut = close.start() if close and len(span[close.end():].split()) > 1 else len(span)
            pieces.append((span[:cut], True))
            for rest in (span[cut:], clause[len(span):]):
                pieces += read(rest, False) if rest.strip() else []
        else:
            head = i + 1 < len(parts) and parts[i + 1] == ":" and bool(_KEY_LEAD_RE.match(clause))
            got = read(clause, not seen, head)
            pieces += got
            if not head and got[-1][1] and (len(got) > 1 or not _KEY_OBJECT_END_RE.search(clause)):
                until = _list_close(parts, i)
            listed = head
        seen = True
    return pieces


def key_values(statement: str, *, host: str = "", hosts=(), skip_hosts=()) -> tuple[list[str], list[str]]:
    """The identifiers of a statement a row can be asked for, by sentence:
    ``(asserted, denied)``. Denied are those of a clause (_KEY_CLAUSE_RE)
    that holds an absence word (_denies: "no row shows X", "X is not in
    these rows"), those inside the span a negation governs in any other
    clause (_key_spans: "the rows do not show X", "do not establish that X
    was sent"; the absence grammar's hedge _HEDGE_RE, "the exfiltration of
    X is not established" states no X) and those in the list a negated head
    opens with a colon (_key_pieces); every other one is asserted: beside a
    denial ("upd.exe sent X, though no row shows the volume", "upd.exe sent
    X and its purpose is not known"), in a universal sentence ("only
    upd.exe sent X") and under a negated verb of negative polarity ("X
    cannot be ruled out", _KEY_FLIP). An
    identifier is a strong entity, an identifier-shaped name (claim_values'
    names: an account, a tool's own word) and a case host the statement
    names other than ``host`` and ``skip_hosts`` (``host:<name>``: the
    claim's own host and the hosts its calls read, which their rows need
    not name). Times and quotations are
    no identifiers. Limits: a registry key, a service or a task name no
    extractor types is not one either; a negation is read by its form, so
    one that takes its object as given ("the firewall did not block the
    sending of X", "the user did not notice that X was sent", "Not in
    doubt: X was sent") denies that object's values too, and so does one about
    something else ("the log does not show a logoff for upd.exe"): a value
    read as denied is not asked of a row, only of the claim (the wording
    key's K2), and is no longer owed by the point the record answers:
    only a later review that reads the words raises it again; a denial's
    list that "and" joins or that no "or"/"nor" closes
    ("do not show X, Y and Z", "do not show X and Y") denies its first
    member only and asserts the rest (fails closed: that correction is
    refused; "X or Y" is read whole and so is "X, Y or Z" of single words,
    _list_close), and so
    does a list behind a comma with a member of more than one word ("do
    not show any archive, the file X, or a transfer", "..., a transfer or
    X"), with more than a word behind its "or" ("..., or any archive named
    X") or with a bare clause behind it ("..., X, or a transfer, in either
    call"), a denied subject that a comma parts from its verb
    ("the data sent, and any archive such as X, is not shown"), a colon
    from its denial ("the claim about X is withdrawn: no row shows X") or
    "and" from a second, negated verb ("X was searched for and was not
    found"), and a negation that a comma parts from its participle ("X
    could not, in either call, be found").
    Read as denied though stated: a fact in the clause of an absence word
    that no comma, contrasting word or "and" in front of a negation parts
    from it: behind a subject or an adverb of its own ("upd.exe sent X and
    the volume was not recorded", "and then was never seen again", "the
    upd.exe that sent X was not recovered") or where the "no" is the
    object or an adjunct of the stating verb ("upd.exe likely sent X with
    no row showing the transfer", "sent X and left no trace"); the
    property form of the object taken as
    given ("the rows do not show the volume of X sent to Y"); and what
    follows a comma in the list of a "Not ...:" head, also a clause with
    its own verb ("Not shown by these rows: the volume, upd.exe sent
    X"); and a one-word member of the list behind a negation where the
    words behind the closing "or" are its predicate with a verb in a
    simple tense, which no function word marks ("the rows do not show the
    volume, X or part of it went to Y", "..., X, or a copy of it left the
    host").
    A hyphenated word of a prose shape is no identifier (_KEY_COMPOUND_RE:
    "HTTPS-session", "command-and-control"), so a name of such a shape
    ("IT-admin", a task "sync-to-cloud") is not asked for."""
    from .universal_from_truncated import _HEDGE_RE, split_sentences
    hosts = list(hosts or ()) or _active_case_hosts()
    skip = {str(h).lower() for h in (*skip_hosts, host) if h}
    asserted: list[str] = []
    denied: list[str] = []
    for sentence in split_sentences(_KEY_CONTRACTION_RE.sub(r"\1 not", statement or "")):
        for text, deny in _key_pieces(sentence, _HEDGE_RE):
            terms = claim_terms(text, hosts, host=host)
            typed, said = claim_values(text, terms)
            words = [w.rstrip(".,;:") for w in _WORD_RE.findall(text)]
            # A word the piece also writes in an identifier's form stays one.
            prose = ({w.lower() for w in words if _KEY_COMPOUND_RE.fullmatch(w)}
                     - {w.lower() for w in words if not _KEY_COMPOUND_RE.fullmatch(w)})
            vals = ([v for v in typed if not v.startswith("ts:")]
                    + [v for v in said if v.startswith("name:") and v[5:] not in prose]
                    + [f"host:{h.lower()}" for h in sorted(terms["hosts"]) if h and h.lower() not in skip])
            side = denied if deny else asserted
            side.extend(v for v in vals if v not in side)
    return asserted, denied


# rows_holding reads ``terms`` for a minute's record only; key_values holds no minute.
_NO_TERMS: dict[str, Any] = {"names": set(), "hosts": set(), "case_hosts": ()}


def _source_words(entry: dict, case_dir=None) -> set[str]:
    """The words that name a call itself, never what it returned, lower
    case: every segment of a path it read, from the case root down (its
    folders and its file; a path outside the case gives none), and its tool
    as a trace or a work order prints it (each program of its command by
    base name; an in-process tool's registered name, its dotted form and
    that form with an underscore). Never a pattern or a filter it was
    given: a value a call was asked for and did not return is not shown."""
    words: set[str] = set()
    try:
        from core.provenance import _case_root, _forms, _not_inputs, input_tokens
        root = _case_root(case_dir)
        for token in input_tokens(entry, root) if root else ():
            rel = os.path.relpath(_forms(token, root)[0], root)
            if not rel.startswith(".."):
                words.update(s.lower() for s in re.split(r"[\\/]+", rel) if s)
        cmd = str(entry.get("cmd") or "").strip()
        if cmd.startswith("<py>:"):
            from core.deferred_intents import mcp_tool_to_dotted
            tool = cmd[5:].split(" ", 1)[0].lower()
            dotted = mcp_tool_to_dotted(tool)
            words.update(w for w in (tool, dotted, dotted.replace(".", "_")) if w)
        else:
            words.update(os.path.basename(t.replace("\\", "/")).lower() for t in _not_inputs(cmd))
    except Exception:  # noqa: BLE001 - what was gathered stands: without a source word the rows alone decide
        return words
    return words


def items_held(values, own: list[dict], *, case_dir=None) -> set[str]:
    """Those of ``values`` (key_values' form) a row of an evidence call among
    ``own`` holds (rows_holding, the one row test), or that name such a call
    itself, its source: a file it was asked to read, and a name that is a
    folder on that file's path or the call's tool (_source_words: "the
    ws01 network log", "table.grep output of call 3" say where a row is
    from, not what it holds). The evidence file a read table was parsed
    from is not here (source_named, held apart). A failed call, or one with no output, holds
    nothing. Limit: a folder named after an account or a host counts as
    named by any read of a file under it."""
    vals = sorted(set(values or ()))
    out: set[str] = set()
    if not vals:
        return out
    for e in evidence_calls(own):
        if e.get("success") is False or not has_output(e):
            continue
        got = rows_holding(vals, e, terms=_NO_TERMS, case_dir=case_dir)
        out |= set(got["read"]) | {v for vs in got["rows"].values() for v in vs}
        left = [v for v in vals if v.startswith("name:") and v not in out]
        if left:
            words = _source_words(e, case_dir)
            out |= {v for v in left if v[5:] in words}
    return out


def source_named(values, own: list[dict], *, case_dir=None) -> set[str]:
    """Those ``file:``/``name:`` values of ``values`` that are the base name
    of a file behind an evidence call among ``own`` (core.provenance
    call_provenance ``sources``: the evidence file a parsed table it read
    was made from): "the System.evtx entries" says where a row of that
    table is from. Kept apart from items_held: such a value counts as shown
    (wording_key's K1, unshown_items), never as a tie to another claim or
    as a record's own evidence, since every read of the table names it.
    Limit: by base name only; a log parsed from a folder credits the
    folder, not the log."""
    wanted = {v for v in values or () if v.startswith(("file:", "name:"))}
    out: set[str] = set()
    if not wanted:
        return out
    try:
        from core.provenance import call_provenance
    except Exception:  # noqa: BLE001
        return out
    for e in evidence_calls(own):
        if e.get("success") is False or not has_output(e):
            continue
        try:
            bases = {p.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
                     for p in call_provenance(e, case_dir).get("sources", ())}
        except Exception:  # noqa: BLE001 - no source, the rows alone decide
            continue
        out |= {v for v in wanted if v.partition(":")[2] in bases}
    return out


def call_hosts(own: list[dict], case_dir=None) -> set[str]:
    """The case hosts the calls among ``own`` read, lower case (call_read_hosts)."""
    return {h.lower() for hs in call_read_hosts(own, case_dir).values() for h in hs}


def unshown_items(statement: str, own: list[dict], *, host: str = "", hosts=(), case_dir=None) -> list[str]:
    """The identifiers of a statement's non-absence sentences (key_values)
    no row of ``own`` holds (items_held): what it asserts that this
    evidence does not show. An absence sentence names what it denies,
    which no row holds by definition, and is left to the absence grammar.
    Presence only: a value in another role passes."""
    asserted, _denied = key_values(statement, host=host, hosts=hosts, skip_hosts=call_hosts(own, case_dir))
    held = items_held(asserted, own, case_dir=case_dir)
    held |= source_named([v for v in asserted if v not in held], own, case_dir=case_dir)
    return [v for v in asserted if v not in held]


def call_rows(entry: dict) -> list[str]:
    """The printed rows of a call (call_view)."""
    return call_view(entry)[0]


def call_view(entry: dict) -> tuple[list[str], dict[int, tuple[str, frozenset[int]]]]:
    """The printed rows of a call and, for the rows of a table whose column
    header names an event-id field, where that field is (_event_id_columns),
    cached per call for the process (a whole-trace
    locate reads every call once). The cache is bounded by total
    characters (ATLAS_CITATION_ROW_CACHE_CHARS); an inverted entity index
    replaces it when traces reach thousands of calls."""
    view = _view(entry)
    return view.rows, view.eid


def _field_key(row: str) -> str:
    """The key of a field line (_FIELD_RE), or "": a JSON row, a walked
    record (it holds line breaks) and a line whose key has the shape of an
    entity (an address, a file, an event id: "peer 10.0.0.9: closed" is a
    message about that peer) are no field. Read without the case's hosts: a
    key that names a case host or a word of the claim is a message line at
    bind time (_View.blocks), since the view outlives new evidence links."""
    if not row or "\n" in row or row.lstrip()[:1] in ("{", "[", '"'):
        return ""
    m = _FIELD_RE.match(row)
    if not m:
        return ""
    key = m.group(1).strip()
    if any(ch.isdigit() or ch in "./" for ch in key):
        from core.entities import checkable_entities
        if checkable_entities(key, []):
            return ""
    return key


def _field_runs(rows: list[str], breaks) -> tuple[dict[int, str], list[tuple[int, int]]]:
    """``({row index: field key}, [(start, end)])``: the field lines of a
    call's rows and the blocks they form. A block is a run of two or more
    field lines printed without a gap, no key twice in one section: the
    lines of one record (Format-List, a mail header, a registry value
    list). It ends before a place the output set rows apart (``breaks``: a
    blank line), a key its open sections already hold (the next record
    starts), a heading (a field line with no value) whose key, its digits
    aside, an open section already holds ("Logon 1:" then "Logon 2:" are
    enumerated records) and a line that is no field and not indented (a
    message line, which stands as a row of its own); an indented line that
    is no field continues the value above it (a long value wrapped by the
    tool) and stays in the block. A field line deeper than the block's
    first field line closes the sections opened deeper than it, so
    "Account Name:" under "Subject:" and again under "New Logon:" is a
    field of each; a heading at the block's top indent opens no section:
    sibling headings with the same keys are records of their own.
    Ceilings: a key repeated at one indent under one heading ends the
    record; records that share no key and no separator read as one block;
    a field between two records' repeated key belongs to the block above
    it; two message lines that start with different words and a colon read
    as fields; a record whose sections are set apart by blank lines, or
    are top-level headings, binds only within a section; sibling headings
    under one parent whose names differ by more than their digits read as
    sections of one record; a YAML list item's first line ("- key: v")
    joins the item above it."""
    keys: dict[int, str] = {}
    spans: list[tuple[int, int]] = []
    start, count, depth, top = -1, 0, 0, 0
    seen: dict[str, int] = {}
    for i, row in enumerate([*rows, ""]):
        key = mark = _field_key(row) if i < len(rows) else ""
        if key:
            keys[i] = key
            depth = len(row) - len(row.lstrip(" \t"))
            if not row[_FIELD_RE.match(row).end():].strip():
                mark = re.sub(r"\d+", "#", key)
            # A field line deeper than the block's top closes the sections
            # opened deeper than it: their keys may stand again under the
            # next heading.
            if start >= 0 and depth > top:
                seen = {k: d for k, d in seen.items() if d <= depth}
        goes_on = bool(key) or (start >= 0 and row[:1] in (" ", "\t") and i < len(rows))
        if start >= 0 and (i in breaks or not goes_on or mark in seen):
            if count >= 2:
                spans.append((start, i))
            start = -1
        if key:
            if start < 0:
                start, count, seen, top = i, 0, {}, depth
            seen[mark] = depth
            count += 1
    return keys, spans


def _where_line(entry: dict) -> tuple[str, str]:
    """``(a pseudo-row, its wording)`` for the equality items of a table
    call's ``where``: every row such a call returns matched ``column =
    value`` (tools.tabular._matches is an AND, the cell equal ignoring
    case), so each returned row holds that cell though ``columns`` left it
    out. The pseudo-row prints the cells as one JSON record, read by the
    entity matchers like a row; other operators (a pattern, an inequality,
    an order) fix no cell. ("", "") for any other call."""
    from core.indicators import _entry_tool, _parsed_args
    if _entry_tool(entry) not in _FILTER_TOOLS and entry.get("mcp_tool") not in _FILTER_TOOLS:
        return "", ""
    args = _parsed_args(entry)[0]
    where = args.get("where") if isinstance(args, dict) else None
    items = [where] if isinstance(where, str) else list(where) if isinstance(where, (list, tuple)) else []
    cells: dict[str, str] = {}
    for item in items:
        try:
            from tools.tabular import split_where_item
            col, op, val = split_where_item(item)
        except Exception:  # noqa: BLE001 - an item the grammar refuses fixes no cell
            continue
        if op == "=":
            cells[str(col)] = str(val)
    if not cells:
        return "", ""
    return (json.dumps(cells, ensure_ascii=False).lower(),
            ", ".join(f"{c} = {v}" for c, v in cells.items()))


class _View:
    """One call's printed rows as the row test reads them: the rows, their
    event-id columns, a trace search's row hosts, the places the output set
    rows apart, the field lines and their blocks (_field_runs), the cells
    the call's filter fixed (_where_line), and each row's stated minutes,
    read once."""
    __slots__ = ("rows", "eid", "hosts", "breaks", "keys", "spans", "where", "where_text", "_times", "_split")

    def __init__(self, rows, eid, hosts, breaks, where=("", "")):
        self.rows, self.eid, self.hosts, self.breaks = rows, eid, hosts, breaks
        self.keys, self.spans = _field_runs(rows, breaks)
        self.where, self.where_text = where if rows else ("", "")
        self._times: dict[int, frozenset[str]] = {}
        self._split: tuple | None = None

    def times(self, i: int) -> frozenset[str]:
        hit = self._times.get(i)
        if hit is None:
            hit = self._times[i] = frozenset(_row_times(self.rows[i]))
        return hit

    def blocks(self, terms: dict[str, Any] | None = None) -> list[range]:
        """The blocks of the call for one claim: a field line whose key
        holds a name of the claim or a case host is a message about it, not
        a field, so it ends the block and stands as a row."""
        terms = terms or {}
        toks = frozenset(terms.get("names") or ()) | frozenset(terms.get("case_hosts") or ()) | frozenset(
            str(h).lower() for h in terms.get("hosts") or ())
        if self._split is not None and self._split[0] == toks:
            return self._split[1]
        bad = {k for k in set(self.keys.values()) if any(t in k for t in toks)} if toks else set()
        out: list[range] = []
        for a, b in self.spans:
            if not any(self.keys.get(i) in bad for i in range(a, b)):
                out.append(range(a, b))
                continue
            start, count = -1, 0
            for i in range(a, b + 1):
                key = self.keys.get(i) if i < b else None
                if i == b or key in bad:
                    if count >= 2:
                        out.append(range(start, i))
                    start, count = -1, 0
                elif key:
                    start = i if start < 0 else start
                    count += 1
        self._split = (toks, out, {i: r for r in out for i in r})
        return out

    def record_of(self, i: int, terms: dict[str, Any] | None = None):
        """The rows of the record row ``i`` belongs to: its block, or itself."""
        self.blocks(terms)
        return self._split[2].get(i) or (i,)

    def lends(self, i: int, terms: dict[str, Any] | None = None) -> frozenset[str]:
        """The minutes row ``i`` borrows when it states none: the next
        row's, when ``i`` stands alone (a row inside a block has its block
        as its record) and no break sets the next row apart (a record never
        runs over a gap). A name line whose time stands on the next line
        (a key path, then its LastWrite) still binds, also when that line
        starts a block."""
        if i + 1 >= len(self.rows) or (i + 1) in self.breaks or len(self.record_of(i, terms)) > 1:
            return frozenset()
        return self.times(i + 1)

    def stated(self, rows) -> set[str]:
        return set().union(*(self.times(i) for i in rows))


def is_trace_search(entry: dict) -> bool:
    """A search_evidence call: its rows are other calls' output, each hit
    naming the call it comes from and that call's host (wiring)."""
    from core.indicators import _entry_tool
    return isinstance(entry, dict) and (_entry_tool(entry) == "search_search_evidence"
                                        or entry.get("mcp_tool") == "search_search_evidence")


def row_host(row: Any) -> str:
    """The host key of a parsed result row (a search hit's host), or "": a
    row that did not parse to a record has none."""
    value = row.get("host") if isinstance(row, dict) else None
    return value.strip() if isinstance(value, str) else ""


def call_row_hosts(entry: dict) -> list[str]:
    """Per printed row of a trace search (call_view's rows, in order), the
    host key of its hit, "" where it has none; [] for any other call, and
    for a search whose output did not parse to records (a cut excerpt)."""
    return _call_view(entry)[2]


def _call_view(entry: dict) -> tuple[list[str], dict[int, tuple[str, frozenset[int]]], list[str]]:
    view = _view(entry)
    return view.rows, view.eid, view.hosts


def _view(entry: dict) -> _View:
    from core.envfile import env_int
    from core.indicators import _output_text, _row_text, _rows_of, printed_rows_and_breaks
    cid = entry.get("call_id")
    excerpt = str(entry.get("stdout_excerpt") or "")
    # The excerpt's head is part of the key: a reader outside the running
    # log (the report's evidence resolver) may hold another case's call
    # under the same id.
    key = (str(entry.get("stdout_file") or ""), len(excerpt), hash(excerpt[:256]))
    # Call ids restart per case: a process that serves several cases keys
    # the cache by the case as well.
    slot = (_active_trace_dir(), cid) if isinstance(cid, int) else None
    if slot is not None:
        hit = _ROW_CACHE.get(slot)
        if hit is not None and hit[0] == key:
            return hit[1]
    rows, breaks = printed_rows_and_breaks(entry)
    headers: list[str] = []
    hosts: list[str] = []
    try:
        from core.indicators import SPILL_READ_CHARS
        raw = _output_text(entry, SPILL_READ_CHARS)
        if raw.lstrip()[:1] == "{":
            parsed, headers = _rows_of(entry, raw)
            if is_trace_search(entry):
                # The records printed_rows keeps, in its order: those that
                # print to a non-blank line.
                hosts = [row_host(r) for r in parsed if _row_text(r).strip()]
                if len(hosts) != len(rows) or not any(hosts):
                    hosts = []
    except Exception:  # noqa: BLE001
        headers, hosts = [], []
    try:
        where = _where_line(entry)
    except Exception:  # noqa: BLE001 - a call whose arguments do not read fixes no cell
        where = ("", "")
    view = _View(rows, _event_id_columns(headers, rows), hosts, breaks, where)
    if slot is not None:
        size = sum(len(r) for r in rows)
        bound = env_int("ATLAS_CITATION_ROW_CACHE_CHARS", 50_000_000)
        if _ROW_CACHE_CHARS[0] + size > bound:
            _ROW_CACHE.clear()
            _ROW_CACHE_CHARS[0] = 0
        _ROW_CACHE[slot] = (key, view)
        _ROW_CACHE_CHARS[0] += size
    return view


# A column header that names the event-id field of a log export or a count
# table (EvtxECmd's EventId, Windows' EventID, "Event ID", EventIdCode):
# format knowledge, like the event-id keys of _EID_CONTEXT.
_EID_HEADER_RE = re.compile(r"^\W*(?:event[\s_]?id(?:code)?|eid|event[\s_]?code)\W*$", re.I)
_TEXT_DELIMS = ("\t", ",", "|")


def _split_cells(line: str, delim: str) -> list[str]:
    return [c.strip().strip("\"'") for c in (line.split(delim) if delim else line.split())]


def _event_id_columns(headers: list[str], rows: list[str]) -> dict[int, tuple[str, frozenset[int]]]:
    """Which printed rows keep their event ids in a column, and where:
    {row index: ("json", indexes)} for every row of a JSON result whose
    header list names an event-id field (its rows are lists), and
    {row index: (delimiter, indexes)} for the rows under a text table's
    header line naming one (tab, comma, pipe or whitespace separated),
    wherever in the output the header stands (after summary lines too),
    until the table ends: a row with a different number of cells. Empty
    when no table names an event-id field."""
    cols = frozenset(i for i, h in enumerate(headers or []) if _EID_HEADER_RE.match(str(h)))
    if cols:
        return {i: ("json", cols) for i in range(len(rows))}
    out: dict[int, tuple[str, frozenset[int]]] = {}
    table: tuple[str, frozenset[int], int] | None = None
    for i, row in enumerate(rows):
        if table is not None:
            delim, tcols, width = table
            if len(_split_cells(row, delim)) == width:
                out[i] = (delim, tcols)
                continue
            table = None
        delim = next((d for d in _TEXT_DELIMS if d in row), "")
        cells = _split_cells(row, delim)
        hcols = frozenset(j for j, c in enumerate(cells) if _EID_HEADER_RE.match(c))
        if hcols and len(cells) > 1:
            table = (delim, hcols, len(cells))
    return out


def _eid_in_columns(value: str, row: str, where: tuple[str, frozenset[int]]) -> bool:
    """The row holds ``value`` as the cell of an event-id column."""
    delim, cols = where
    if delim == "json":
        try:
            cells = json.loads(row)
        except ValueError:
            return False
        if not isinstance(cells, list):
            return False
        return any(i < len(cells) and str(cells[i]).strip() == value for i in cols)
    cells = _split_cells(row, delim)
    return any(i < len(cells) and cells[i] == value for i in cols)


_READ_PATHS: dict[tuple[str, int], tuple[frozenset[str], frozenset[str]]] = {}
_LINKS_STAMP: dict[str, tuple[int, int]] = {}


def _forget_read_paths_on_new_links(where: str, case_dir) -> None:
    """The hosts behind a call's paths come from the case's evidence links:
    when that file changes (a host linked or relabelled), the memo for the
    case and the provenance classes cached with it are dropped."""
    from core.evidence_links import links_path
    root = str(case_dir) if case_dir else os.path.dirname(where)
    try:
        st = os.stat(links_path(root))
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        stamp = (0, 0)
    seen = _LINKS_STAMP.get(where)
    if seen == stamp:
        return
    _LINKS_STAMP[where] = stamp
    if seen is None:
        return
    for key in [k for k in _READ_PATHS if k[0] == where]:
        del _READ_PATHS[key]
    from core.provenance import reset_cache
    reset_cache()


def _read_paths(entry: dict, case_dir=None) -> tuple[frozenset[str], frozenset[str]]:
    """``(excluded file entities, hosts)`` of a call: the names of the files
    it was asked to read (a claim naming only the file a grep was pointed at
    is not shown by that grep) and the case hosts behind its evidence paths
    (host affinity, lower-cased), both from core.provenance.call_provenance.
    A file is named by where it resolves and by the spelling the call was
    given (core.provenance._forms): a host folder linked to material kept
    elsewhere is named by its link in every view the analyst copies from.
    Memoized per case and call id: what a recorded call read does not change,
    and a whole-trace locate asks for every call once per finding.
    Unbounded per process, one small entry per call; bound it if a
    process serves many large cases."""
    cid = entry.get("call_id")
    where = str(case_dir or _active_trace_dir())
    if where:
        _forget_read_paths_on_new_links(where, case_dir)
    slot = (where, cid) if isinstance(cid, int) and where else None
    if slot is not None and slot in _READ_PATHS:
        return _READ_PATHS[slot]
    try:
        from core.provenance import _case_root, _forms, call_provenance, input_tokens
        prov = call_provenance(entry, case_dir)
        root = _case_root(case_dir)
        spelled = {_forms(t, root)[0] for t in input_tokens(entry, root)} if prov["paths"] else set()
    except Exception:  # noqa: BLE001
        return frozenset(), frozenset()
    excluded: set[str] = set()
    for path in {*prov["paths"], *spelled}:
        base = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
        if base:
            excluded.add(f"file:{base}")
            excluded.add(f"path:{path.lower()}")
    out = (frozenset(excluded), frozenset(h.lower() for h in prov["hosts"]))
    if slot is not None:
        _READ_PATHS[slot] = out
    return out


def call_records(terms: dict[str, Any], entry: dict, *, case_dir=None) -> list[dict[str, Any]]:
    """Every record of ``entry`` that shows the claim's terms, the strongest
    first (most strong entities, then most minutes; the earlier record on a
    tie): a call that is not evidence or did not run shows nothing; a call
    that read evidence of a case host does not show a claim that names
    hosts but not that one. A record is one block of field lines
    (_field_runs) or one printed row (the next row's minutes borrowed by a
    row that states none and stands alone, _View.lends); a row inside a
    block that shows the claim is read as that block, never as a record of
    its own. Each is read line by line (_lines_show); every row of a
    filtered table call also holds the cells its filter fixed
    (_where_line). A hit names its rows (``rows``, indexes into call_view's
    rows): this is the one record unit every reader of a citation binds by
    (citation_result, locate, citation_supports, calls_showing,
    shown_values, _quotation_rows, the attribution gates). Ceilings, read
    per line still: a file bound to its hash (_pair_rows) and a quotation's
    words (quote_rows)."""
    from core.forensic_citation import citation_class
    if not isinstance(entry, dict) or entry.get("success") is False or citation_class(entry) != "evidence":
        return []
    excluded, hosts = _read_paths(entry, case_dir)
    # Host labels compare case-insensitively: a claim may write a host in
    # another case than the Evidence Links label.
    named = {h.lower() for h in terms["hosts"]}
    if named and hosts and not (named & hosts):
        return []
    view = _view(entry)
    rows = view.rows
    extra = [(view.where, None)] if view.where else []
    # A call that read only hosts the claim names prints those hosts' rows:
    # the host label a name needs stands in the call's provenance (a log
    # rarely prints its own host), as in a trace search's hit of such a host.
    own = bool(named and hosts and hosts <= named)

    def of_named(i: int) -> bool:
        return bool(named and view.hosts and view.hosts[i] and view.hosts[i].lower() in named)

    found: list[dict[str, Any]] = []
    for block in view.blocks(terms):
        hit = _lines_show(terms, [(rows[i], view.eid.get(i)) for i in block], exclude=excluded,
                          stated=lambda block=block: view.stated(block),
                          host_ok=own or all(of_named(i) for i in block))
        if hit:
            found.append({**hit, "rows": list(block)})
    inside = {i for hit in found for i in hit["rows"]}
    for i, row in enumerate(rows):
        # A trace search's hit is judged by the host of the call it comes
        # from, as that call would be; a hit without the key as before.
        if i in inside or (named and view.hosts and view.hosts[i] and view.hosts[i].lower() not in named):
            continue
        hit = _lines_show(terms, [(row, view.eid.get(i)), *extra], exclude=excluded,
                          stated=lambda i=i: view.times(i), borrow=lambda i=i: view.lends(i, terms),
                          host_ok=own or of_named(i))
        if hit:
            found.append({**hit, "rows": [i, i + 1] if hit.get("borrowed") else [i]})
    found.sort(key=lambda hit: hit["rows"][0])
    found.sort(key=lambda hit: (-len(hit["strong"]), -len(hit["times"])))
    return found


def call_shows(terms: dict[str, Any], entry: dict, *, case_dir=None) -> dict[str, Any] | None:
    """The strongest record of ``entry`` that shows the claim's terms
    (call_records), or None."""
    hits = call_records(terms, entry, case_dir=case_dir)
    return hits[0] if hits else None


def call_read_hosts(entries, case_dir=None) -> dict[int, list[str]]:
    """``{call_id: [case labels]}``: the case hosts whose evidence each
    evidence call read, as the Evidence Links spell them (_read_paths), and
    for a trace search the hosts its hits name (call_row_hosts). A host that
    is no longer a case label is dropped; a call that read no case host is
    left out."""
    from core.forensic_citation import citation_class, known_case_hosts
    labels = {h.lower(): h for h in known_case_hosts(case_dir or _active_case_dir() or None) if h}
    out: dict[int, list[str]] = {}
    for e in entries or ():
        cid = e.get("call_id") if isinstance(e, dict) else None
        if not isinstance(cid, int) or citation_class(e) != "evidence":
            continue
        if is_trace_search(e):
            read = {h.lower() for h in call_row_hosts(e) if h}
        else:
            read = set(_read_paths(e, case_dir)[1])
        names = sorted({labels[h] for h in read if h in labels})
        if names:
            out[cid] = names
    return out


def locate(statement: str, entries: list[dict], hosts=(), *, exclude=(), claim_host: str = "",
           limit: int = 3, case_dir=None) -> list[int]:
    """The evidence calls of the whole trace whose rows show ``statement``,
    best first (most strong entities, then times, then newest), at most
    ``limit`` of them; ``exclude`` are the ids already cited."""
    # Every statement with a strong entity (or a time-bound name) is located,
    # whether or not the universal or negative grammar flags it; one with
    # neither, a genuine absence among them, never is. Ceiling: a flagged
    # statement whose only strong entity is what it calls absent counts a
    # row holding that entity as showing it.
    terms = claim_terms(statement, hosts, host=claim_host)
    if not terms["strong"] and not (terms["names"] and terms["times"]):
        return []
    skip = {int(c) for c in exclude if c is not None}
    scored: list[tuple[tuple, int]] = []
    for e in entries:
        if not isinstance(e, dict) or e.get("type") != "tool_call" or not has_output(e):
            continue
        cid = int(e.get("call_id") or 0)
        if not cid or cid in skip:
            continue
        hit = call_shows(terms, e, case_dir=case_dir)
        if hit:
            scored.append(((len(hit["strong"]), len(hit["times"]), cid), cid))
    scored.sort(reverse=True)
    return [cid for _k, cid in scored[:limit]]


# A hash bound to files. A file written with its own digest in parentheses
# ("a.jpg (MD5 H)", "a.jpg (SHA256: H, 4096 bytes)") or a digest written with
# its file ("H (a.jpg)") is a pair of that one name, read first; the
# parenthesis is then taken out. In what is left, a clause (split at "; ",
# " (", ") ", ", ", ". " and dashes) holding exactly one full-length hash
# (the MD5, SHA-1 and SHA-256 lengths) and one or more file names (a
# basename with a public file extension, core.entities.FILE_EXTENSIONS) says
# those files have that hash. Lexical shapes only, no knowledge of a case.
# A name set off from its hash by that punctuation outside these
# two parenthetical forms, an abbreviated hash, or a clause with two hashes
# forms no pair, and the check is silent there.
_PAIR_SPLIT_RE = re.compile(r";|\s\(|\)(?=\s|$|[.,;:](?:\s|$))|,\s|\.\s|\s[-\u2013\u2014]\s|[\u2013\u2014]")
_PAIR_HASH = r"(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})"
_PAIR_HASH_RE = re.compile(r"(?<![0-9a-f])" + _PAIR_HASH + r"(?![0-9a-f])", re.I)
# A file name is at most 255 characters (the common file-system limit),
# which also bounds the backtracking over a long dotted token.
_PAIR_NAME = r"[^\s/\\:*?\"'<>|`,;]{1,255}\.[A-Za-z0-9]{1,8}"
_PAIR_NAME_RE = re.compile(r"[^\s/\\:*?\"'<>|`,;]{1,255}\.([A-Za-z0-9]{1,8})(?![\w])")
_PAREN_NAME_DIGEST_RE = re.compile(r"(" + _PAIR_NAME + r")\s*(\([^()]*\))")
_PAREN_DIGEST_NAME_RE = re.compile(r"(?<![0-9a-f])(" + _PAIR_HASH + r")\s*(\(\s*(" + _PAIR_NAME + r")\s*\))", re.I)
# Each name of a clause must share a row with its hash ("A and B share MD5
# H" says both have it): replayed over every finding with a pair on the
# recorded traces, no true pairing was refused this way.
# Known false refusals: a second file named in the clause for another reason
# ("H is the MD5 of a.exe extracted from b.zip", "a.exe launched by b.exe has
# MD5 H") is held to the digest too (tests pin them).
PAIR_EACH_NAME = True


def _file_names(text: str) -> list[str]:
    """The file names ``text`` holds, lower-cased, in order."""
    from core.entities import FILE_EXTENSIONS
    return list(dict.fromkeys(
        m.group(0).lower().rstrip(".") for m in _PAIR_NAME_RE.finditer(text)
        if m.group(1).lower() in FILE_EXTENSIONS and not _PAIR_HASH_RE.fullmatch(m.group(0).split(".")[0])))


def _file_digests(text: str) -> set[str]:
    """The full-length hashes of ``text``, lower-cased (hash_pairs blanks
    the import hashes out first)."""
    return {m.group(0).lower() for m in _PAIR_HASH_RE.finditer(text)}


def _digest_in_row(digest: str, row: str) -> bool:
    """Whether ``row`` (a printed row, lower-cased as call_rows gives it)
    prints ``digest`` as a file's digest: an occurrence the row labels an
    import hash does not count."""
    from core.entities import imphash_labelled
    i = row.find(digest)
    while i >= 0:
        if not imphash_labelled(row, i):
            return True
        i = row.find(digest, i + 1)
    return False


def shown_as_imphash(digest: str, entries: list[dict]) -> bool:
    """Whether the rows of ``entries`` print ``digest`` and every time as an
    import hash: the value a statement then calls a file's digest is the
    hash of its import list."""
    seen = False
    for e in entries or []:
        if not isinstance(e, dict) or e.get("success") is False:
            continue
        for row in _pair_rows(e):
            if digest in row:
                if _digest_in_row(digest, row):
                    return False
                seen = True
    return seen


def hash_pairs(statement: str) -> list[tuple[str, tuple[str, ...]]]:
    """(hash, file names) for each parenthetical pair and each clause of
    ``statement`` that binds file names to one hash, lower-cased, in order.
    A value the statement writes as an import hash forms no pair: it is the
    hash of an import list that unrelated files share, never one file's
    digest. Each occurrence is read once on the whole statement
    (core.entities.imphash_labelled) and blanked out, so a clause cut from
    it never loses the label."""
    from core.entities import imphash_labelled
    whole = text = statement or ""
    for m in _PAIR_HASH_RE.finditer(whole):
        if imphash_labelled(whole, m.start()):
            text = text[:m.start()] + " " * (m.end() - m.start()) + text[m.end():]
    out: list[tuple[str, tuple[str, ...]]] = []
    spans: list[tuple[int, int]] = []
    for m in _PAREN_NAME_DIGEST_RE.finditer(text):
        digests = _file_digests(m.group(2))
        names = _file_names(m.group(1))
        if len(digests) == 1 and names:
            out.append((digests.pop(), (names[-1],)))
            spans.append(m.span(2))
    for m in _PAREN_DIGEST_NAME_RE.finditer(text):
        names = _file_names(m.group(3))
        if names and not any(a <= m.start(2) < b for a, b in spans):
            out.append((m.group(1).lower(), (names[-1],)))
            spans.append(m.span(2))
    for a, b in sorted(spans, reverse=True):
        text = text[:a] + " " + text[b:]
    for clause in _PAIR_SPLIT_RE.split(text):
        hashes = _file_digests(clause)
        if len(hashes) != 1:
            continue
        names = tuple(_file_names(clause))
        if names:
            out.append((hashes.pop(), names))
    return list(dict.fromkeys(out))


def _digest_records(data: dict) -> bool:
    """A record in one of the result's top-level lists holds a digest: the
    records are rows of their own (a folder's hashes), not parts of one."""
    return any(isinstance(v, list) and any(
        isinstance(r, dict) and any(isinstance(x, str) and _PAIR_HASH_RE.fullmatch(x.strip()) for x in r.values())
        for r in v) for v in data.values())


def _pair_rows(entry: dict) -> list[str]:
    """The rows a pair is looked for in: the call's printed rows, or for a
    record result (a JSON object that is no result set and whose listed
    records hold no digest: a hash of one file beside the files of the same
    content) the whole call as one row, since every field of it is said of
    the one subject."""
    rows = call_rows(entry)
    try:
        import json as _json
        from core.indicators import _ROW_KEYS, SPILL_READ_CHARS, _output_text
        raw = _output_text(entry, SPILL_READ_CHARS).lstrip()
        if raw[:1] == "{":
            data = _json.loads(raw)
            if (isinstance(data, dict) and not any(isinstance(data.get(k), list) for k in _ROW_KEYS)
                    and not _digest_records(data)):
                return [" ".join(rows)]
    except (ValueError, TypeError):
        pass
    return rows


def _name_in_row(name: str, row: str) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", row) is not None


def _pair_names_shown(entry: dict, digest: str, names: tuple[str, ...]) -> set[str]:
    """The names of the pair that stand in one row of ``entry`` with the hash,
    and for a tool whose registration says it digests its input
    (``digests_input``) the name of its one input file when a row prints the
    hash: such a tool's digest is of that file whether or not a row repeats
    the name (an image verifier prints the hashes alone). The name may arrive
    as the tail of a spaced file name (the name rule stops at a space)."""
    out: set[str] = set()
    rows = _pair_rows(entry)
    hit = False
    for row in rows:
        if _digest_in_row(digest, row):
            hit = True
            out |= {n for n in names if _name_in_row(n, row)}
    rest = [n for n in names if n not in out]
    if hit and rest:
        base = _digested_input(entry)
        if base:
            out |= {n for n in rest if base == n or base.endswith(" " + n)}
    return out


def _digested_input(entry: dict) -> str:
    """The base name, lower-cased, of the one file a digesting tool's call
    was given; "" for another tool or a call naming several paths."""
    try:
        from core.coverage_ledger import _entry_tool
        from core.evidence_identity import argument_paths
        from tools.tool_capabilities import tool_declares
        if not tool_declares(_entry_tool(entry), "digests_input"):
            return ""
        paths = argument_paths(entry)
    except Exception:  # noqa: BLE001
        return ""
    if len(paths) != 1:
        return ""
    tail = paths[0].split("::")[-1].replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return tail.strip().lower()


def unshown_pairs(statement: str, cited: list[dict]) -> list[tuple[str, tuple[str, ...]]]:
    """The pairs of ``statement`` no row of the ``cited`` calls shows: with
    PAIR_EACH_NAME the names not shown with their hash, else all the names
    of a clause none of whose names is."""
    out: list[tuple[str, tuple[str, ...]]] = []
    for digest, names in hash_pairs(statement):
        shown: set[str] = set()
        for e in cited:
            if isinstance(e, dict) and e.get("success") is not False:
                shown |= _pair_names_shown(e, digest, names)
        missing = tuple(n for n in names if n not in shown)
        if missing and (PAIR_EACH_NAME or len(missing) == len(names)):
            out.append((digest, missing))
    return out


def pair_showing_calls(pairs: list[tuple[str, tuple[str, ...]]], tool_calls: list[dict], *,
                       exclude=()) -> dict[tuple[str, str], int]:
    """For each (hash, name) of ``pairs``, the newest evidence call of the
    trace (not in ``exclude``) whose row shows them together."""
    from core.forensic_citation import citation_class
    skip = {int(c) for c in exclude if c is not None}
    out: dict[tuple[str, str], int] = {}
    want = [(d, n) for d, names in pairs for n in names]
    for e in reversed(tool_calls or []):
        if not want:
            break
        cid = int(e.get("call_id") or 0) if isinstance(e, dict) else 0
        if (not cid or cid in skip or e.get("type") != "tool_call" or e.get("success") is False
                or not has_output(e) or citation_class(e) != "evidence"):
            continue
        for d, n in list(want):
            if n in _pair_names_shown(e, d, (n,)):
                out[(d, n)] = cid
                want.remove((d, n))
    return out


def pair_detail(pairs, showing: dict[tuple[str, str], int], finding_call_id: int = 0) -> str:
    """What a pair status says: which call shows each file with its hash
    (and that it ran after the finding), or that no call does."""
    parts = []
    for d, names in pairs:
        for n in names:
            cid = showing.get((d, n))
            if cid:
                later = ", which ran after this finding," if finding_call_id and cid > finding_call_id else ""
                parts.append(f"call {cid}{later} shows {n} with {d[:16]}")
            else:
                parts.append(f"no call shows {n} with {d[:16]} in one row")
    return "a hash bound to a file: " + "; ".join(parts)


# The detail a not_checkable status carries when the claim names only the
# file its cited call read.
READ_FILE_DETAIL = ("the cited call read the file the finding names; the statement names no value "
                    "a row could show")


def _record(entry: dict, rows, role: str) -> dict[str, Any]:
    """One stored citation record: the call, the span of its printed rows
    (first and last index into call_view's rows; a record is one row or one
    run of rows), a short digest of those rows' text, and its role: "bind"
    (the record that shows the claim) or "value" (a row holding one value
    of a claim no record binds)."""
    first, last = min(rows), max(rows)
    text = "\n".join(_view(entry).rows[first:last + 1])
    return {"call": int(entry.get("call_id") or 0), "span": [int(first), int(last)],
            "digest": hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:12], "role": role}


def record_rows(entry: dict, record: dict, *, display: bool = False) -> list[str] | None:
    """The printed rows a stored citation record names, or None when the
    call's rows are no longer the ones it was written against (its digest
    differs: the output is read further or by another rule now). The one
    reader of a stored record: its span counts in call_view's rows. With
    ``display`` the rows as cited_output shows them (case kept, a record as
    key=value pairs, one visible line each)."""
    try:
        first, last = (int(x) for x in record.get("span") or ())
    except (TypeError, ValueError):
        return None
    every = _view(entry).rows if isinstance(entry, dict) else []
    rows = every[first:last + 1] if 0 <= first <= last else []
    if not rows or len(rows) != last - first + 1:
        return None
    if hashlib.sha1("\n".join(rows).encode("utf-8", "replace")).hexdigest()[:12] != record.get("digest"):
        return None
    if not display:
        return rows
    from core.indicators import _output_text, _row_text, _rows_of
    raw = [r for r in _rows_of(entry, _output_text(entry, SPILL_READ_CHARS))[0] if _row_text(r).strip()]
    return [_display_row(r) for r in (raw if len(raw) == len(every) else every)[first:last + 1]]


def record_ids(entry: dict, rows=None) -> frozenset[str]:
    """What a call's records showed, one id per cell: a digest of the
    record's place in its file (core.shown_rows' (source, sheet, _row) key)
    with one column and its value, Atlas's bookkeeping keys (INTERNAL_KEYS)
    left out. ``rows``: indexes into call_view's rows (a stored record's
    span, the finding side). None: the records the row view showed (the
    entry's ``view_row_ids`` by shown_rows.shown_records' place rule, the
    read side), all or nothing: the ids stand only when as many records
    give them as the view showed. A read is covered when its ids lie inside
    a finding's: every cell it showed was held by a bound record of the
    same row, so a re-read under a wider column list, or of a cell cut
    another way (over the table tool's cell cap), is not.

    Only a table row that carries its place (``_row`` and ``_sheet``,
    tools/tabular.py) gives ids: a plugin output's flattened rows
    (indicators.flat_records) number their place in that output, and two
    outputs over one image would share them. Limit: a line, text, flat or
    plugin read gives none and keeps the call-id rule of its reader. Empty
    when the echo-free reader is off, when the records and call_view's rows
    do not align, when the call names no source, or on any error."""
    try:
        from core import shown_rows as S
        from core.indicators import _echo_free_on, _output_text, _parsed_args, _row_text, _rows_of
        from core.table_rows import INTERNAL_KEYS
        if not _echo_free_on() or not isinstance(entry, dict):
            return frozenset()
        raw = _output_text(entry, SPILL_READ_CHARS)
        recs = [r for r in _rows_of(entry, raw, keep_gaps=True)[0] if _row_text(r).strip()]
        if not recs or len(recs) != len(_view(entry).rows):
            return frozenset()
        args = _parsed_args(entry)[0]
        source = S.source_of(args if isinstance(args, dict) else {}, S.parse_text(raw)[0])
        if not source:
            return frozenset()
        if rows is None:
            wanted = entry.get("view_row_ids")
            picked = S.shown_records(recs, wanted) if isinstance(wanted, list) else None
            if not picked or len(picked) != int(entry.get("view_rows_shown") or 0):
                return frozenset()
        else:
            picked = [recs[i] for i in rows if 0 <= i < len(recs)]
        out: set[str] = set()
        for r in picked:
            if not (isinstance(r, dict) and "_row" in r and "_sheet" in r):
                return frozenset()
            key = f"{S._key(r, 0, source, {})}|"
            out.update(S._digest(key + json.dumps([k, v], ensure_ascii=False, default=str))
                       for k, v in r.items() if k not in INTERNAL_KEYS)
        return frozenset(out)
    except Exception:  # noqa: BLE001 - a read without ids keeps the call-id rule
        return frozenset()


def _value_label(value: str) -> str:
    kind, _, text = value.partition(":")
    return f'"{text}"' if kind == "quote" else text


_APART = "Atlas's row check finds no one row or block holding them together"


def citation_detail_text(result: dict) -> str:
    """The stored detail of a not_shown or shown_apart result, a clause the
    Evidence Gaps line and the record line print: for not_shown only the
    values that are shown nowhere, were only asked for, or stand only in
    another host's output, and the host a binding row does not name; for
    shown_apart where each value stands, and that it is Atlas's row check
    that found no one row or block holding them (the output may print one
    record over parts the check reads apart). At most 400 characters."""
    values = [v for v in result.get("values") or [] if v.get("state") != "host"]
    near = next((v for v in result.get("values") or [] if v.get("state") == "host"), None)
    if result.get("status") == "shown_apart":
        calls = sorted({v.get("call") for v in values})
        if len(calls) == 1:
            return (f"call {calls[0]} prints {', '.join(v['value'] for v in values[:6])} in separate parts of "
                    f"its output; {_APART}")[:400]
        return ("tool output shows " + ", ".join(f"{v['value']} (call {v.get('call')})" for v in values[:6])
                + f", in different calls; {_APART}")[:400]
    if result.get("status") != "not_shown" or not values:
        return str(result.get("detail") or "")
    gone = [v["value"] for v in values if v["state"] == "nowhere"]
    parts: list[str] = []
    if gone and len(gone) == len(values) and near is None:
        parts.append(f"no tool output in the trace shows what it names ({', '.join(gone)[:200]})")
    elif gone:
        parts.append("no tool output in the trace shows " + ", ".join(gone[:6]))
    parts += _detail_parts(result, values, near)
    return "; ".join(parts)[:400]


def _detail_parts(result: dict, values: list[dict], near) -> list[str]:
    hosts = ", ".join(result.get("hosts") or [])
    parts = [f"{v['value']} was asked for (call {v.get('call')}) and no row printed it"
             for v in values if v["state"] == "request"][:3]
    parts += [f"{v['value']} stands only in output read from {v.get('host') or 'another host'} "
              f"(call {v.get('call')})" + (f", not from {hosts}" if hosts else "")
              for v in values if v["state"] == "other_host"][:3]
    if near is not None:
        parts.append(host_gap_text(near))
    return parts


def host_gap_text(near: dict) -> str:
    """The clause of a host value (state "host": citation_split,
    _host_gap): which call prints the statement's names or quotation, with
    its times, in a row that does not name the host. The one wording of
    every reader (the stored detail, the record line, the presence line)."""
    shown = f'"{near["quote"]}"' if near.get("quote") else near.get("names") or "its values"
    when = f" with {near['times']}" if near.get("times") else ""
    return f"call {near.get('call')} prints {shown}{when} in a row that does not name {near['value']}"


def citation_line(result: dict) -> str:
    """What record_finding tells the analyst about a not_shown or
    shown_apart result, rendered from the result the status came from (one
    computation; no reader words it again): per value what is missing and
    what to do about it. A finding whose values are all shown is never told
    to leave one out."""
    values = [v for v in result.get("values") or [] if v.get("state") != "host"]
    near = next((v for v in result.get("values") or [] if v.get("state") == "host"), None)
    if result.get("status") == "shown_apart":
        return (citation_detail_text(result) + "; the report says so. A call that prints them in one row "
                "(a parsed table) binds them: cite it if one does.")
    if not values:
        return ""
    gone = [v["value"] for v in values if v["state"] == "nowhere"]
    parts = _detail_parts(result, values, near)
    if not parts:
        return (f"no call in the trace shows {', '.join(gone[:6])}; the report states that. Cite the "
                "call whose row carries it, or leave that detail out.")
    advice = ["Cite the call whose row carries it, or leave that detail out."] if gone else []
    if any(v["state"] == "request" for v in values):
        advice.append("Read what was asked for first, or leave that detail out.")
    if any(v["state"] == "other_host" for v in values):
        advice.append("Cite a call that read the host the finding names, or correct the host.")
    if near is not None:
        advice.append("Cite a call whose row names the host, or correct the host.")
    head = [f"no call in the trace shows {', '.join(gone[:6])}"] if gone else []
    return "; ".join(head + parts) + "; the report states that. " + " ".join(advice)


def citation_split(statement: str, cited: list[dict], tool_calls: list[dict], *, host: str = "", hosts=(),
                   case_dir=None, terms=None) -> dict[str, Any]:
    """Why no record binds a checkable statement: ``not_shown`` when a
    value the binding test reads stands in no eligible row, or
    ``shown_apart`` when each stands in some row and no one record holds
    them as the statement binds them. The values are the ones the test
    reads: every strong entity and minute; the identifier names when the
    statement binds by a name (it has no strong entity) and its quotations
    when a quotation is its sighting (_quotation_rows), one sighted member
    of either group being enough, as for the test. A statement bound by a
    name whose record holds name and time but not the host label (a case of
    several hosts) is not_shown, and the result names that host. The result
    carries ``values`` (per value its state, call and row), ``records``
    (shown_apart: the value rows) and the rendered ``detail``."""
    terms = terms or claim_terms(statement, hosts, host=host)
    cited_evidence = evidence_calls(cited)
    read: set[str] = set()
    for entry in cited_evidence:
        read |= _read_paths(entry, case_dir)[0]
    strong = sorted(terms["strong"])
    names = [f"name:{n}" for n in sorted(terms["names"])] if not strong and terms["times"] else []
    quotes = [f"quote:{q}" for q in quoted_values(statement)] if not (terms["strong"] - read) else []
    values = strong + names + quotes + [f"ts:{t}" for t in sorted(terms["times"])]
    seen = _sightings(terms, values, tool_calls, case_dir=case_dir, cited=cited_evidence)
    for group in (names, quotes):
        if any(seen[v]["state"] in _SEEN for v in group):
            values = [v for v in values if v not in group or seen[v]["state"] in _SEEN]
    by = {int(e.get("call_id") or 0): e for e in tool_calls if isinstance(e, dict)}
    near = None
    if names and terms["hosts"] and not terms.get("one_host"):
        relaxed = {**terms, "one_host": True}
        for entry in reversed(evidence_calls(tool_calls)):
            hit = call_shows(relaxed, entry, case_dir=case_dir) if has_output(entry) else None
            if hit:
                near = {"value": ", ".join(sorted(terms["hosts"])), "state": "host",
                        "call": int(entry.get("call_id") or 0), "row": hit["rows"][0],
                        "names": ", ".join(sorted(hit.get("names") or ())),
                        "times": ", ".join(sorted(hit["times"]))}
                break
    apart = near is None and all(seen[v]["state"] in _SEEN for v in values)
    records: list[dict] = []
    if apart:
        for call, row in dict.fromkeys((seen[v]["call"], seen[v]["row"]) for v in values):
            if call in by:
                records.append(_record(by[call], [row], "value"))
    result = {"status": "shown_apart" if apart else "not_shown", "located": [],
              "values": [{"value": _value_label(v), **seen[v]} for v in values] + ([near] if near else []),
              "records": records[:_MAX_RECORDS], "hosts": sorted(terms["hosts"]), "detail": ""}
    result["detail"] = citation_detail_text(result)
    return result


def citation_status(statement: str, cited: list[dict], located: list[int], host: str,
                    tool_calls: list[dict], *, hosts=(), case_dir=None,
                    finding_call_id: int = 0) -> tuple[str, list[int], str]:
    """``(status, located ids, detail)`` of citation_result: the view its
    callers that need no more read."""
    result = citation_result(statement, cited, located, host, tool_calls, hosts=hosts, case_dir=case_dir,
                             finding_call_id=finding_call_id)
    return result["status"], result["located"], result["detail"]


def citation_result(statement: str, cited: list[dict], located: list[int], host: str,
                    tool_calls: list[dict], *, hosts=(), case_dir=None,
                    finding_call_id: int = 0) -> dict[str, Any]:
    """The one computation of a finding's citation status, its located ids,
    a detail and the records behind it: ``cited`` (an analyst-cited
    evidence call shows it), ``located`` (no cited call does, a call of the
    trace does), ``shown_apart`` (each value it names stands in tool
    output, and no one record holds them together), ``not_shown`` (a value
    stands in no eligible output), ``not_checkable`` (nothing a tool output
    could show), or ``own_words`` (it cites only the run's own words or
    lookups and names something checkable). ``located`` are ids known
    already (record time); they are re-checked, and the whole trace is
    searched when they do not show the claim.

    Order: the cited rows, then the absence branch (a flagged statement
    whose cited complete search grounds it is cited), then the located ids
    and the whole-trace locate. Every statement with a strong entity (or a
    time-bound name) is located when neither settles it, whether or not the
    universal or negative grammar flags it. A statement whose only
    strong entities are files its cited call read is not_checkable with
    READ_FILE_DETAIL: the read is not a sighting of the name and no row
    entity stands for the content. A statement whose cited rows show it but
    bind a file to a hash no cited row shows them together in
    (unshown_pairs) is located by the calls that do, with pair_detail
    (naming a call that ran after ``finding_call_id``), or not_shown. Only
    the last not_shown splits (citation_split).

    Returns {"status", "located", "detail", "records", "values"}:
    ``records`` are the binding records of the cited or located calls
    (_record, at most _MAX_RECORDS), or the value rows of shown_apart;
    ``values`` the per-value sightings of the split, in process only (the
    node stores status, detail and records)."""
    terms = claim_terms(statement, hosts, host=host)
    checkable = bool(terms["strong"]) or bool(terms["names"] and terms["times"])
    cited_evidence = evidence_calls(cited)
    evidence = [e for e in cited_evidence if has_output(e)]
    read_file_only = bool(terms["strong"]) and any(
        terms["strong"] <= _read_paths(e, case_dir)[0] for e in cited_evidence)

    def result(status: str, ids=(), detail: str = "", records=(), gap=None) -> dict[str, Any]:
        # ``gap``: the host value (_host_gap) of a statement its cited rows
        # show but for the host, rendered as the detail.
        return {"status": status, "located": list(ids), "detail": host_gap_text(gap) if gap else detail,
                "records": list(records)[:_MAX_RECORDS], "values": [gap] if gap else []}

    def binds(entries) -> list[dict]:
        # Every binding record of each call (call_records), each call's
        # strongest first and then each call's next: the node's bound
        # (_MAX_RECORDS) keeps one record of every binding call.
        per = [[_record(e, hit["rows"], "bind") for hit in call_records(terms, e, case_dir=case_dir)]
               for e in entries]
        return [recs[k] for k in range(max(map(len, per), default=0)) for recs in per if k < len(recs)]

    shown = binds(evidence) if checkable else []
    if shown:
        missing = unshown_pairs(statement, evidence)
        if not missing:
            return result("cited", records=shown)
        showing = pair_showing_calls(missing, tool_calls, exclude=[e.get("call_id") for e in cited])
        detail = pair_detail(missing, showing, finding_call_id)
        if len(showing) == sum(len(names) for _d, names in missing):
            return result("located", sorted(set(showing.values())), detail, shown)
        return result("not_shown", detail=detail, records=shown)
    absence = is_absence_claim(statement)
    # A flagged statement whose cited complete search grounds it is cited,
    # before any other call's row is looked at: a row elsewhere that holds
    # what an absence calls missing contradicts it and must not relabel the
    # finding as located (nor lower its tier). Its positive sentences still
    # bind the host they name as a positive statement does (_positive_part);
    # ``gap`` is the host value when only the host fails.
    gap = None
    if absence and citation_supports(statement, cited, tool_calls=tool_calls, host=host,
                                     hosts=hosts) is True:
        bound, gap = _positive_part(statement, cited_evidence, hosts=hosts, host=host, case_dir=case_dir)
        if bound:
            return result("cited")
    if checkable:
        by = {int(e.get("call_id") or 0): e for e in tool_calls if isinstance(e, dict)}
        records = binds([by[int(c)] for c in located if int(c) in by])
        if records:
            return result("located", list(dict.fromkeys(r["call"] for r in records)), records=records)
        found = locate(statement, tool_calls, hosts, exclude=cited_ids({"input_call_ids": [
            e.get("call_id") for e in cited]}), claim_host=host, case_dir=case_dir)
        if found:
            return result("located", found, records=binds([by[c] for c in found if c in by]))
    # A quotation of the statement standing in a cited call's rows is a
    # sighting too (quote_rows): a statement whose checkable content is its
    # quoted text, or a time and a name no row test binds, is cited by the
    # call that printed the words. Judged after the located ids and the
    # trace locate, so a statement another call shows by its rows stays
    # "located" (the located lowering's superset holds); and never for a
    # statement that names a value a row could show besides the quotation.
    quoted = None if absence else _quotation_rows(statement, terms, cited_evidence, case_dir)
    if quoted is not None:
        return result("cited", records=[_record(quoted[0], quoted[1], "bind")])
    if not absence:
        # A quotation the cited rows show, its time in its record, with only
        # the host unbound: not_shown naming the host, not "names nothing".
        gap = _host_gap(statement, terms, cited_evidence, case_dir, names=False)
        if gap:
            return result("not_shown", gap=gap)
    if absence:
        if cited and not cited_evidence:
            return result("own_words")
        return result("not_shown", gap=gap)
    if not checkable:
        return result("not_checkable")
    if read_file_only:
        return result("not_checkable", detail=READ_FILE_DETAIL)
    if cited and not cited_evidence:
        return result("own_words")
    return citation_split(statement, cited_evidence, tool_calls, host=host, hosts=hosts, case_dir=case_dir,
                          terms=terms)


# Quoted text a statement presents as verbatim: paired double quotes,
# straight or curly. Its words are runs of 2+ word characters, casefolded,
# in any script.
_QUOTED_RE = re.compile(r'"([^"\n]*)"|“([^”\n]*)”')
_WORD_TOKEN_RE = re.compile(r"\w{2,}")
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")


def _word_tokens(text: str) -> list[str]:
    return _WORD_TOKEN_RE.findall(str(text or "").casefold())


def quoted_values(statement: str) -> list[str]:
    """The quotations of a statement a row must show, each as its word tokens
    joined by one space: a quotation of two or more words, or one word that
    holds a non-ASCII letter (a script written without spaces; a one-word
    quotation with a diacritic, "café", is a value by the same rule: the
    strict direction). An ellipsis splits a quotation into parts. A
    one-word ASCII quotation ("staging") is a label, not a value: the
    presence check leaves it to the evaluator."""
    out: list[str] = []
    for m in _QUOTED_RE.finditer(statement or ""):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        for part in re.split(r"\.\.\.|…", body):
            toks = _word_tokens(part)
            if len(toks) >= 2 or (len(toks) == 1 and _NON_ASCII_RE.search(toks[0])):
                out.append(" ".join(toks))
    return list(dict.fromkeys(out))


def quote_rows(quotes: list[str], rows: list[str]) -> dict[str, list[int]]:
    """{quotation: the indexes of the rows that show it}. A quotation of three
    or more words may run across row breaks (a tool cuts long text into
    lines, strings at a non-ASCII apostrophe); a shorter one must stand in
    one row, a single word as a substring of it."""
    toks = [_word_tokens(r) for r in rows]
    out: dict[str, list[int]] = {}
    stream: list[str] = []
    owner: list[int] = []
    for i, t in enumerate(toks):
        stream += t
        owner += [i] * len(t)
    joined = " " + " ".join(stream) + " "
    starts: dict[int, int] = {}
    pos = 1
    for j, t in enumerate(stream):
        starts[pos] = j
        pos += len(t) + 1
    for q in quotes:
        words = q.split()
        if len(words) >= 3:
            k = joined.find(" " + q + " ")
            if k >= 0 and k + 1 in starts:
                first = starts[k + 1]
                out[q] = sorted(set(owner[first:first + len(words)]))
        elif len(words) == 2:
            hit = [i for i, t in enumerate(toks) if (" " + q + " ") in (" " + " ".join(t) + " ")]
            if hit:
                out[q] = hit
        else:
            hit = [i for i, r in enumerate(rows) if q in str(r).casefold()]
            if hit:
                out[q] = hit
    return out


def _quotation_rows(statement: str, terms: dict[str, Any], evidence: list[dict],
                    case_dir=None) -> tuple[dict, list[int]] | None:
    """The call and rows in which a quotation of ``statement`` is its
    sighting, among ``evidence`` (the cited evidence calls), or None: only
    when the statement names no strong entity outside the files those calls
    read (an address or a hash beside the quotation is the row test's to
    find, and a quotation must not stand in for it), and, when it states
    minute times, with one of them in the record of a row the quotation
    spans (call_shows' record unit: the row or its block). Host affinity as
    in call_records' name test: a quotation is words and a time that any
    host's output can print, so a statement that names a host is sighted
    only when the case holds one host (_one_host), the call read only hosts
    the statement names, the rows are a trace search's hits of such a host,
    or a row of the record names it (_host_bound)."""
    quotes = quoted_values(statement)
    if not quotes:
        return None
    read: set[str] = set()
    for entry in evidence:
        read |= _read_paths(entry, case_dir)[0]
    if terms["strong"] - read:
        return None
    wanted = {h.lower() for h in terms["hosts"]}
    for entry in evidence:
        if entry.get("success") is False or not has_output(entry):
            continue
        _excluded, call_hosts = _read_paths(entry, case_dir)
        if wanted and call_hosts and not (wanted & call_hosts):
            continue
        view = _view(entry)
        for _q, ix in quote_rows(quotes, view.rows).items():
            if not terms["times"]:
                if _host_bound(terms, view, ix, call_hosts):
                    return entry, list(ix)
                continue
            for i in ix:
                record = view.record_of(i, terms)
                stated = view.stated(record)
                for j in record:
                    stated |= set().union(*_claim_side(terms["times"], view.rows[j]))
                rows = sorted(set(ix) | set(record))
                if terms["times"] & stated and _host_bound(terms, view, rows, call_hosts):
                    return entry, rows
    return None


def _host_bound(terms: dict[str, Any], view: "_View", rows, call_hosts) -> bool:
    """Whether ``rows`` of a call bind the hosts a claim names as the name
    test does (call_records): it names none, the case holds one host
    (_one_host), the call read only hosts it names (``call_hosts``,
    _read_paths), the rows are a trace search's hits of such a host, or one
    of them, or the filter line of a filtered table call (``view.where``,
    the cells the filter fixed, as call_records reads it), names one. A row
    a trace search took from another host never binds."""
    from core.forensic_citation import host_mentioned
    wanted = {h.lower() for h in terms["hosts"]}
    if not wanted or terms.get("one_host"):
        return True
    rows = list(rows)
    row_hosts = [view.hosts[j].lower() for j in rows if view.hosts and view.hosts[j]]
    if any(h not in wanted for h in row_hosts):
        return False
    lines = [view.rows[j] for j in rows] + ([view.where] if view.where else [])
    return (bool(call_hosts and call_hosts <= wanted) or bool(rows) and len(row_hosts) == len(rows)
            or any(host_mentioned(h, line) for h in terms["hosts"] for line in lines))


def _positive_part(statement: str, evidence: list[dict], *, hosts=(), host: str = "",
                   case_dir=None) -> tuple[bool, dict | None]:
    """``(bound, gap)`` for a statement the absence grammar flags, whose
    cited complete search grounds its absences: whether what it states that
    a row could show (names with a minute time, or a quotation) binds the
    hosts it names, or the finding's own host, by the test a positive
    statement gets: the name test's records (call_records) or a quotation's
    (_quotation_rows) in the cited calls, a file a cited call read being no
    row value (READ_FILE_DETAIL). ``gap`` is the host value (_host_gap) when
    the cited rows show it but for its host.

    The positive part (the sentences the grammar does not flag) is judged
    on its own terms (an entity or a host that only an absence sentence
    names is not its). Bound: no host, one host, a strong entity in the part
    (the row test's and the presence check's, whose host binding is
    host-free), or nothing in it a row could show. Limit: the host such a
    part names ("on HOST the folder was listed") is then judged with the
    absence, host-free today as for an absence stated alone.

    A flagged sentence can hold a sighting in a clause the sentence
    splitter does not cut ("X started at T on HOST, and no other task is
    recorded"). Each flagged sentence whose terms, strong entities set
    aside (they may be what it calls missing), hold names and a minute time
    or a quotation, and that a cited row record holds with the host relaxed
    (_host_gap) while the strict test does not bind it, is a sighting
    unbound but for its host. One held only by a call that read another
    case host's evidence, which _host_gap skips, is a sighting too, lowered
    with no host value (the attribution line is the record's cited-hosts
    line). One that no record holds even so ("no logon by jdoe after T") is
    an absence, the absence branch's. Limit: a sentence that writes another
    host's sighting without naming that host ("it ran at T on the other
    workstation") is lowered with it; naming the host binds it."""
    from .universal_from_truncated import split_sentences
    sentences = split_sentences(statement)
    read: set[str] = set()
    for entry in evidence:
        read |= _read_paths(entry, case_dir)[0]
    live = [e for e in evidence if e.get("success") is not False and has_output(e)]

    def shows(text: str, bare: dict[str, Any]) -> bool:
        return bool(bare["names"] and bare["times"] or quoted_values(text))

    def bound(text: str, bare: dict[str, Any]) -> bool:
        return (bool(bare["names"] and bare["times"])
                and any(call_records(bare, e, case_dir=case_dir) for e in live)
                or bool(quoted_values(text)) and _quotation_rows(text, bare, live, case_dir) is not None)

    positive = " ".join(s for s in sentences if not is_absence_claim(s))
    terms = claim_terms(positive, hosts, host=host) if positive.strip() else None
    if terms is not None and terms["strong"] - read:
        return True, None
    if terms is not None and terms["hosts"] and not terms["one_host"]:
        bare = {**terms, "strong": set()}
        if shows(positive, bare) and not bound(positive, bare):
            return False, _host_gap(positive, bare, live, case_dir)
    for sentence in sentences:
        if not is_absence_claim(sentence):
            continue
        bare = {**claim_terms(sentence, hosts, host=host), "strong": set()}
        if shows(sentence, bare) and not bound(sentence, bare):
            gap = _host_gap(sentence, bare, live, case_dir)
            if gap is not None or bare["hosts"] and not bare["one_host"] and bound(
                    sentence, {**bare, "hosts": {*bare["hosts"], *bare["case_hosts"]}, "one_host": True}):
                return False, gap
    return True, None


def _host_gap(statement: str, terms: dict[str, Any], evidence: list[dict], case_dir=None, *,
              names: bool = True) -> dict | None:
    """The host value of a statement whose cited ``evidence`` shows it but
    for the host it names, or None: its quotation's record with the host
    relaxed (_quotation_rows on a case read as one host), else, with
    ``names``, a record of the name test (call_records) so relaxed. The
    value is citation_split's host state: ``value`` (the hosts), ``call``,
    ``row`` and ``quote`` or ``names``, ``times``; host_gap_text renders it.
    A call that read another host's evidence gives none (both tests skip
    it), so such a statement keeps the line of its status."""
    if not terms["hosts"] or terms.get("one_host"):
        return None
    relaxed = {**terms, "one_host": True}
    value = ", ".join(sorted(terms["hosts"]))
    hit = _quotation_rows(statement, relaxed, evidence, case_dir)
    if hit is not None:
        entry, rows = hit
        quote = next((q for q, ix in quote_rows(quoted_values(statement), _view(entry).rows).items()
                      if set(ix) & set(rows)), "")
        # Shown as the statement wrote it (quoted_values keeps word tokens),
        # cut so the line's host clause stays within the record line's bound.
        raw = {" ".join(_word_tokens(p)): p.strip() for m in _QUOTED_RE.finditer(statement)
               for p in re.split(r"\.\.\.|…", m.group(1) if m.group(1) is not None else m.group(2))}
        return {"value": value, "state": "host", "call": int(entry.get("call_id") or 0), "row": rows[0],
                "quote": textwrap.shorten(raw.get(quote, quote), 80, placeholder="..."),
                "times": ", ".join(sorted(terms["times"]))}
    if names and not terms["strong"] and terms["names"] and terms["times"]:
        for entry in evidence:
            recs = call_records(relaxed, entry, case_dir=case_dir)
            if recs:
                return {"value": value, "state": "host", "call": int(entry.get("call_id") or 0),
                        "row": recs[0]["rows"][0], "names": ", ".join(sorted(recs[0].get("names") or ())),
                        "times": ", ".join(sorted(recs[0]["times"]))}
    return None


def shown_values(statement: str, own: list[dict], *, hosts=(), host: str = "", case_dir=None,
                 tool_calls: list[dict] | None = None, supporting_evidence: str = "") -> dict[str, Any]:
    """The presence check a CONFIRMED statement must pass (record_finding):
    every checkable entity, minute time and quotation it states stands in a
    row of its own cited evidence calls (``own``), a time only in a row that
    also holds one of its entities or quotations, or in the row printed
    after that row when it states no time of its own and stands alone
    (_View.lends), or in another line of the block it stands in. A
    statement with no entity and no quotation binds its times to a row
    holding one of its identifier-shaped names; one without a name either
    shows a time in any of its cited rows. A sentence the absence
    grammar flags is judged by its cited complete search instead
    (citation_supports). Files a cited call was asked to read are its
    source, not values. The check is about presence, never meaning: a value
    shown in another role (the source address where the statement says
    destination) passes, and identifier names, counts and the reading of a
    row are the evaluator's. Returns {"unshown": [...], "unsupported": [the
    absence sentences no cited complete search grounds], "shown": n}."""
    from .universal_from_truncated import split_sentences
    hosts = list(hosts or ()) or _active_case_hosts()
    strong: set[str] = set()
    times: set[str] = set()
    quotes: list[str] = []
    named_hosts: set[str] = {host} if host else set()
    names: set[str] = set()
    unsupported: list[str] = []
    for sentence in split_sentences(statement):
        if is_absence_claim(sentence):
            if citation_supports(sentence, own, tool_calls=list(tool_calls or []),
                                 supporting_evidence=supporting_evidence, host=host,
                                 hosts=hosts) is not True:
                unsupported.append(sentence)
            continue
        terms = claim_terms(sentence, hosts, host=host)
        strong |= terms["strong"]
        times |= terms["times"]
        named_hosts |= terms["hosts"]
        names |= terms["names"]
        quotes += [q for q in quoted_values(sentence) if q not in quotes]
    # What anchors a time: the statement's entities or quotations; without
    # either, its names; without a name either, any row.
    by_name = not strong and not quotes
    read: set[str] = set()
    shown: set[str] = set()
    for entry in evidence_calls(own):
        if entry.get("success") is False or not has_output(entry):
            continue
        excluded, call_hosts = _read_paths(entry, case_dir)
        read |= strong & excluded
        if named_hosts and call_hosts and not ({h.lower() for h in named_hosts} & call_hosts):
            continue
        view = _view(entry)
        rows, eid_rows = view.rows, view.eid
        qmap = quote_rows(quotes, rows)
        # The cells the call's filter fixed stand in every row it returned.
        fixed = {e for e in strong if e not in excluded and _entity_in_row(e, view.where)} if view.where else set()
        unit = {"names": names, "hosts": named_hosts, "case_hosts": tuple(str(h).lower() for h in hosts if h)}
        for i, row in enumerate(rows):
            ents = {e for e in strong if e not in excluded and _entity_in_row(e, row, eid_rows.get(i))} | fixed
            quoted = {f"quote:{q}" for q, ix in qmap.items() if i in ix}
            anchored = bool(ents or quoted)
            if by_name and times:
                low = row.lower()
                anchored = not names or any(
                    re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w-])", low) for n in names)
            if anchored:
                shown |= ents | quoted
                # The anchor's record: the row (the next row's time borrowed
                # when it states none) and, when it stands in a block, the
                # block's lines (call_shows' unit).
                seen = set(view.times(i)) or set(view.lends(i, unit))
                for j in view.record_of(i, unit):
                    seen |= view.times(j)
                    seen |= set().union(*_claim_side(times, rows[j]))
                shown |= {f"ts:{t}" for t in times if t in seen}
    values = (strong - read) | {f"ts:{t}" for t in times} | {f"quote:{q}" for q in quotes}
    return {"unshown": sorted(v for v in values if v not in shown), "unsupported": unsupported,
            "shown": len(values & shown),
            "quotes_shown": len({v for v in values & shown if v.startswith("quote:")})}


# How the evaluator reads a cited call (cited_output): a long row as its
# head, which names the record, and a window around each value the finding
# names, "…" for what is left out; a call no row of which matches, by its
# first rows.
_ROW_HEAD, _ROW_WINDOW, _HEAD_ROWS = 100, 90, 3
# A word of prose joined by hyphens ("anti-forensic"): no identifier. Known
# limit: a lowercase hyphenated tool name (ssh-keygen, apt-get) has the same
# shape and escapes the names advisory, which is advisory only.
_PROSE_HYPHEN_RE = re.compile(r"[a-z]+(?:-[a-z]+)+")
# A date or a clock in a statement (ISO, US, dotted day first, a month by
# its name with the day before or after it, a time of day), so that a date
# written with no clock leaves no year among the statement's numbers. A
# month is its name as the reader reads it (MONTH_NAME), never a word that
# begins with one ("Marked 3 4624 events" keeps 4624).
_MONTH_WORD = MONTH_NAME + r"\.?"
_DATE_PART_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?|\d{1,2}/\d{1,2}/\d{4}|"
                           r"\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?|(?<![\d.])\d{1,2}\.\d{1,2}\.(?:19|20)\d{2}(?![\d.])|"
                           rf"(?<![a-z]){_MONTH_WORD}[ \t]+\d{{1,2}}(?:st|nd|rd|th)?,?[ \t]+\d{{4}}(?!\d)|"
                           rf"(?<!\d)\d{{1,2}}(?:st|nd|rd|th)?[ \t/-]+{_MONTH_WORD},?[ \t/-]+\d{{4}}(?!\d)", re.I)


# Characters that would start a new line or hide text inside a shown row:
# the line and paragraph breaks (LF, CR, VT, FF, NEL, LS, PS), the control
# characters, and the format characters (category Cf: a zero-width joiner,
# a direction override). Each is shown as a visible escape, so a row stays
# one line, can never read as one of Atlas's own lines of the block, and
# keeps its own characters: a right-to-left override in a file name or a
# look-alike letter in a domain is an indicator the evaluator must see.
_INVISIBLE_RE = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029]")
_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(c: str) -> str:
    code = ord(c)
    return _ESCAPES.get(c) or (f"\\x{code:02x}" if code < 0x100 else
                               f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")


def _visible(text: str) -> str:
    """``text`` as one line of visible characters, its own characters kept:
    any "cited output" phrase (a copy of Atlas's marker, found on a folded
    copy, tools._gates._match.neutral_request_text) rewritten as the
    analyst's words, then every break, control and format character shown
    as an escape, so evidence text can neither forge Atlas's lines nor its
    block."""
    from ._match import neutral_request_text
    shown = neutral_request_text(str(text or ""))
    if shown.isascii():
        return _INVISIBLE_RE.sub(lambda m: _escape(m.group()), shown)
    return "".join(_escape(c) if _INVISIBLE_RE.match(c) or unicodedata.category(c) == "Cf" else c
                   for c in shown)


# What stands before the text of a result's cut end (core.indicators.CutRow)
# wherever a row is shown: the text is there, a whole record is not.
CUT_ROW_MARK = "[cut at the read bound, not a whole record] "


def _display_row(row: Any, times=()) -> str:
    """A row as printed, one visible line (_visible); a record as key=value
    pairs, without Atlas's own row annotations (keys starting "_") and empty
    cells. A Unix time count in the record's time column (the one the table
    view picks) is followed by the moment the view printed for it, so the
    evaluator reads the minute the analyst read; one in a minute of
    ``times`` elsewhere in the row by its moment too (_with_moments), read
    on the row's own text before the escapes, as the row test reads it (a
    tab after a count is a boundary there, its escape is not)."""
    if isinstance(row, dict):
        from core.table_rows import cell, epoch_moment, time_column_names
        tcols = time_column_names(list(row), [[cell(v) for v in row.values()]])
        moment = epoch_moment(cell(row.get(tcols[0]))) if len(tcols) == 1 else ""
        text = " | ".join(f"{k}={v}" + (f" ({moment.replace('T', ' ')} UTC)" if moment and k == tcols[0] else "")
                          for k, v in row.items()
                          if not str(k).startswith("_") and v not in (None, "", "-", [], {}))
    else:
        from core.indicators import CutRow
        text = row if isinstance(row, str) else json.dumps(row, ensure_ascii=False, default=str)
        if isinstance(row, CutRow):
            text = CUT_ROW_MARK + text
    return _visible(_with_moments(text, times))


# How much of a long row the windows around the finding's words may add up
# to: the head and the value windows always show, word windows only while
# the row stays under this. One bound for every row; a budget
# from the room if the rows crowd it out.
_ROW_BOUND = 600


def _merged(spans) -> list[list[int]]:
    out: list[list[int]] = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _witness(text: str, needles, words=()) -> str:
    """The row's head and a window around each needle (the values the row
    matched, always) and each word (the finding's words it holds, while the
    shown text stays under _ROW_BOUND), merged."""
    if len(text) <= _ROW_HEAD + 2 * _ROW_WINDOW:
        return text
    low = text.casefold()

    def span(n):
        k = low.find(str(n).casefold()) if n else -1
        return (max(0, k - _ROW_WINDOW), min(len(text), k + len(str(n)) + _ROW_WINDOW)) if k >= 0 else None

    spans = [(0, _ROW_HEAD)] + [s for s in map(span, needles) if s]
    for w in words:
        s = span(w)
        if s and sum(b - a for a, b in _merged(spans + [s])) <= _ROW_BOUND:
            spans.append(s)
    merged = _merged(spans)
    return " … ".join(text[a:b] for a, b in merged) + (" …" if merged[-1][1] < len(text) else "")


def _rows_word(n: int) -> str:
    return f"{n} row" if n == 1 else f"{n} rows"


def _with_moments(text: str, times) -> str:
    """A row's text, before its escapes, with the UTC moment printed after
    each Unix time count that falls in a minute the finding states (the
    count the row test read, _claim_side), so the evaluator reads the
    minute the gate bound; not where the view printed the moment already
    (_display_row)."""
    if not times or not any(ch.isdigit() for ch in text):
        return text
    from core.table_rows import epoch_moment

    def moment(m: re.Match) -> str:
        at = epoch_moment(m.group(0))
        stamp = f" ({at.replace('T', ' ')} UTC)"
        if at[:16].replace("T", " ") not in times or text.startswith(stamp, m.end()):
            return m.group(0)
        return m.group(0) + stamp

    return _COUNT_TOKEN_RE.sub(moment, text)


def _scan_scope(entry: dict) -> str:
    """What a table search covered, as its own output states it (the match
    count beside tools.tabular._scan_fields), with every filter that count
    counts: " (pattern P: M of N rows scanned matched)" for a grep, "where
    A and B" (each item as given) for a filter call; under a time window
    the window, the count without it (matched_rows_all) and the matches it
    could not place (untimed_rows); the row cap named when the scan stopped
    at it. A claim that these are all the rows, or the only ones, is then
    judged on the call. "" when the output states no such counts, is not
    one JSON object within the read size, or a filter the count depends on
    cannot be read (a filter call whose arguments do not parse, a window
    asked with no all-count in the output): a count without its filter
    reads as a count of the whole file. Ceiling: a spill past
    SPILL_READ_CHARS loses the clause; the counts follow the rows, so read
    its tail if large searches need it.
    A count over groups prints its groups as its rows
    (core.indicators._count_groups), so this head states the rest: one that
    lists none matched no row, since every row its filter passes falls in a
    group, an empty cell too: " (where W: 0 of N rows scanned matched)",
    over several tables (core.stack) " (where W: 0 rows matched in the K
    tables counted, T1, ...)"; one over several tables that found groups
    "D groups matched in the K tables counted, ...", and a page that lists
    fewer than D (core.stack's offset; past the last group it lists none)
    says so; the tables a stack could not count (its ``errors``) follow. A
    filter call over ragged rows (tabular._ragged_fields) says how many are
    bound to columns by position, since a where item may then miss a value
    that sits under another column's name; a grep reads every cell. The
    result's own void fact (tabular._void_fields, core.stack's void_note:
    to its first full stop or semicolon, with void_sources cut at 120
    characters with its mark) follows the count, since a zero
    over a column that holds no value is no evidence about it."""
    from core.indicators import (
        SPILL_READ_CHARS,
        _count_groups,
        _entry_tool,
        _output_text,
        _parsed_args,
    )
    try:
        data = json.loads(_output_text(entry, SPILL_READ_CHARS))
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""

    def count(v) -> bool:
        return isinstance(v, int) and not isinstance(v, bool)
    def n(k: int, word: str) -> str:
        return f"{k} {word}" if k == 1 else f"{k} {word}s"
    matched, scanned, pattern = data.get("matched_rows"), data.get("rows_scanned"), data.get("pattern")
    groups, found = _count_groups(entry, data), data.get("distinct_groups")
    grouped = matched is None and groups is not None and count(found)
    tables: list[str] = []
    if grouped:
        matched = None if found else 0
        if not count(scanned):
            tables = [str(s.get("source") or "?") for s in data.get("sources") or () if isinstance(s, dict)]
    if not ((count(matched) and (count(scanned) or tables)) or (grouped and found and (tables or not groups))):
        return ""

    def clip(text) -> str:
        # A plain cut with its mark: a filter cut without one reads as the whole filter.
        t = _visible(" ".join(str(text).split()))
        return t if len(t) <= 120 else t[:117] + "..."
    args = _parsed_args(entry)[0]
    args = args if isinstance(args, dict) else {}
    what, filtered = "", False
    if isinstance(pattern, str) and pattern:
        what = f"pattern {clip(pattern)}: "
    elif _entry_tool(entry) in _FILTER_TOOLS or entry.get("mcp_tool") in _FILTER_TOOLS:
        if not args:
            return ""
        where = args.get("where")
        items = [where] if isinstance(where, str) else list(where) if isinstance(where, (list, tuple)) else []
        what, filtered = (f"where {clip(' and '.join(str(i) for i in items))}: ", True) if items else ("", False)
    start, end = (data.get(k) or args.get(k) for k in ("time_start", "time_end"))
    every, untimed = data.get("matched_rows_all"), data.get("untimed_rows")
    on = f" in the {n(len(tables), 'table')} counted, {clip(', '.join(tables))}" if tables else ""
    if count(matched):
        scope = f"{matched} of {scanned} rows scanned matched" if count(scanned) else f"{matched} rows matched{on}"
    else:
        at = data.get("offset") if count(data.get("offset")) else args.get("offset")
        scope = f"{n(found, 'group')} matched" + (on or (f" in {scanned} rows scanned" if count(scanned) else ""))
        if len(groups) < found:
            scope += "; this page" + (f", offset {at}," if count(at) else "") + (
                f" lists {len(groups)}" if groups else " lists none")
    errors = [str(e) for e in data.get("errors") or () if isinstance(e, str)] if groups is not None else []
    if errors:
        scope += f"; {n(len(errors), 'table')} not counted: {clip('; '.join(errors))}"
    ragged = data.get("ragged_rows")
    if filtered and count(ragged) and ragged > 0 and count(scanned):
        scope += f"; {ragged} of {scanned} rows ragged, bound to columns by position"
    if count(every):
        span = " ".join(f"{w} {clip(v)}" for w, v in (("from", start), ("to", end)) if v) or "asked"
        scope += f" inside the time window {span}; {every} matched with no window"
        if count(untimed) and untimed > 0:
            scope += f", {untimed} of them with no time the window could place"
    elif start or end:
        return ""
    cap = "; the scan stopped at its row cap, rows past it unread" if data.get("scan_capped") is True else ""
    note, named = data.get("void_note"), data.get("void_sources")
    void = ""
    if isinstance(note, str) and note.strip():
        void = "; " + _visible(re.split(r"[.;]\s", note.strip(), maxsplit=1)[0].rstrip("."))
        if isinstance(named, dict) and named:
            void += " (void_sources: " + clip("; ".join(
                f"{s}: {', '.join(str(c) for c in (cols if isinstance(cols, list) else [cols]))}"
                for s, cols in named.items())) + ")"
    return f" ({what}{scope}{cap}{void})"


def _needle(value: str) -> str:
    kind, _, text = value.partition(":")
    if kind == "quote":
        return text.split()[0]
    if kind == "ts":
        return text.split()[-1]
    return text


def cited_output(finding: str, evidence: str, call_ids, *, host: str = "", case_dir=None,
                 room: int | None = None) -> str:
    """What the cited calls printed, for the evaluator beside the analyst's
    account: per call a header (the host its evidence paths belong to, its
    rows, how many match a value the finding or its evidence names, how many
    are shown) and its rows, read with the echo-free reader the view uses, so
    a row's #n is its place in the output and the call's own request is never
    output. A call whose rows fit its share of ``room`` is shown whole: an
    unshown row is what made the evaluator read a value as unobserved when a
    claim binds values (an identifier with the record that types it) or lists items the
    matcher does not extract (folder names, subjects). A larger call shows
    one witness per value, then the rows holding the most of the finding's
    values and then its words, and its header counts the rows left out. A long row shows its
    head and a window around each matched value and each word of the
    finding it holds (the field that binds a value, such as the account
    beside a command, stays visible). Every row is one visible line
    (_visible). A table call's header names the cells its filter fixed
    (every row it returned matched them, _where_line), a record the row
    test bound over several rows is named in the header ("rows #a-#b print
    one record") and, over the share, shown first: its lines that hold a
    value, then its other lines while they fit; a Unix time count in a
    minute the finding states is followed by its moment (_with_moments).
    A call that is the run's own words gives no rows; a
    background job's start stands for its outcome. The last lines name what
    Atlas's matcher found in no cited row: the finding's entities, times and
    quotations, and, as an advisory, its identifier names. The matcher can
    miss a value printed in another form; the rows decide. ``room`` bounds
    the rows in characters: rows past it are counted, never dropped
    unsaid."""
    from core.coverage_ledger import resolved_entry
    from core.execution_log import log
    from core.forensic_citation import citation_class
    from core.indicators import SPILL_READ_CHARS, _output_text, _row_text, _rows_of
    case_dir = case_dir or _active_case_dir() or None
    hosts = _active_case_hosts()
    by = log.index().by_call_id or {}
    finding_text = str(finding or "").replace("\\\\", "\\")
    text = f"{finding_text}\n{evidence or ''}"
    sel = claim_terms(text, hosts, host=host)
    own_terms = claim_terms(finding_text, hosts, host=host)
    names = set(own_terms["names"])
    quotes = quoted_values(text)
    # Sizes, offsets, ports and ids name rows; the parts of a date or a clock
    # (a year is in every row of a timeline) do not, so they are taken out.
    from core.evidence_index import strip_written
    undated = _DATE_PART_RE.sub(" ", strip_written(text))
    nums = {t for t in _word_tokens(undated) if len(t) >= 4 and any(ch.isdigit() for ch in t)}
    # The finding's own words: a long row's window opens around each one
    # the row holds, so what binds a value (an account, a key name) is shown
    # even when the matcher has no term for it.
    words = {t for t in _word_tokens(finding_text) if len(t) >= 4}
    room = room if room is not None else 10 ** 9
    lines: list[str] = []
    used = 0
    cited: list[dict] = []
    names_seen: set[str] = set()
    times_seen: set[str] = set()
    all_rows: list[str] = []
    ids: list[int] = []
    for c in call_ids or []:
        try:
            ids.append(int(c))
        except (TypeError, ValueError):
            continue
    order = list(dict.fromkeys(c for c in ids if c > 0))
    for k, cid in enumerate(order):
        entry = by.get(cid)
        if not isinstance(entry, dict):
            lines.append(f"[call {cid}] not in this run's trace")
            continue
        if entry.get("type") != "tool_call" or citation_class(entry) == "own_words":
            # A reason call, or a tool call that is the run restating itself
            # (a record, a note, a hypothesis made through a tool): named,
            # never shown as rows.
            what = (entry.get("tool") or entry.get("mcp_tool")
                    or str(entry.get("cmd") or "").split(" ", 1)[0].replace("<py>:", "")
                    or entry.get("type") or "entry")
            lines.append(f"[call {cid}] the run's own words ({what}), not tool output")
            continue
        seen = resolved_entry(case_dir, entry)
        if seen is None:
            lines.append(f"[call {cid}] no outcome yet (a job still running, or stopped by Atlas)")
            continue
        if seen.get("success") is False:
            lines.append(f"[call {cid}] failed: {_visible(str(seen.get('stderr') or 'no output')[:160])}")
            continue
        cited.append(entry)
        tool = str(entry.get("mcp_tool") or str(entry.get("cmd") or "").split(" ", 1)[0]).replace("<py>:", "")
        target = _visible(str(entry.get("evidence_ref") or ""))
        lookup = citation_class(entry) == "external_lookup"
        excluded, call_hosts = _read_paths(entry, case_dir)
        # The host the call's evidence paths belong to, by the case's label:
        # a row of a host's log rarely prints the host's name.
        of_host = ", ".join(next((h for h in hosts if h.lower() == c), c) for c in sorted(call_hosts))
        head = f"[call {cid}] {tool}" + (f" on {target}" if target else "") + (
            f" of host {of_host}" if of_host else "") + (
            " (outside lookup: what a provider returned for the value it was asked about)" if lookup else "")
        view = _view(entry)
        rows, eid_rows = view.rows, view.eid
        if view.where_text:
            head += f" (every row matched {_visible(view.where_text)}, the call's filter)"
        head += _scan_scope(entry)
        raw_rows = [r for r in _rows_of(entry, _output_text(entry, SPILL_READ_CHARS))[0] if _row_text(r).strip()]
        shown_rows = [_display_row(r, sel["times"])
                      for r in (raw_rows if len(raw_rows) == len(rows) else rows)]
        # The record the row test bound, when it runs over several rows.
        bind = call_shows(own_terms, entry, case_dir=case_dir) or {}
        block = bind.get("rows") if len(bind.get("rows") or ()) > 1 else []
        # A borrowed minute is what Atlas assumed, never a record the rows print.
        one = ((f"; row #{block[0] + 1} states no time, and Atlas's row check read row #{block[1] + 1}'s for it"
                if bind.get("borrowed") else f"; rows #{block[0] + 1}-#{block[-1] + 1} print one record")
               if block else "")
        sf = str(entry.get("stdout_file") or "")
        size = os.path.getsize(sf) if sf and os.path.exists(sf) else 0
        cut = f", read to {SPILL_READ_CHARS:,} of {size:,} characters" if size > SPILL_READ_CHARS else ""
        if not rows:
            lines.append(f"{head}: printed no row{cut}")
            continue
        qmap = quote_rows(quotes, rows)
        hits: list[tuple[int, set[str]]] = []
        all_rows += rows
        bound: dict[int, set[str]] = {}
        minute_rows: set[int] = set()
        # The cells the call's filter fixed stand in every row it returned
        # (the head names them, the count clause too). Like a name every row
        # holds they pick no row and take none of the call's room; a row
        # that states the finding's minute is a record with them, as the
        # row test reads it (call_records' where line).
        fixed = {e for e in sel["strong"] if e not in excluded and _entity_in_row(e, view.where)} \
            if view.where else set()
        for i, row in enumerate(rows):
            stated = set(view.times(i)).union(*_claim_side(sel["times"], row))
            times_seen |= stated
            if stated & sel["times"]:
                minute_rows.add(i)
            h = {e for e in sel["strong"]
                 if e not in excluded and e not in fixed and _entity_in_row(e, row, eid_rows.get(i))}
            hn = {n for n in names if re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w-])", row)}
            names_seen |= hn
            h |= {f"name:{n}" for n in hn}
            h |= {f"quote:{q}" for q, ix in qmap.items() if i in ix}
            toks = set(_word_tokens(row))
            h |= {f"num:{n}" for n in nums if n in toks}
            bound[i] = words & toks
            # A time alone picks no row. It is a match in a row of the record
            # the row test bound (never the row a borrowed minute came from,
            # see `one` above) and in a row of a filter that fixed a value.
            if h or (stated & sel["times"] and (fixed or (i in block and not bind.get("borrowed")))):
                h |= {f"ts:{t}" for t in sel["times"] if t in stated}
                hits.append((i, h))
        # A word of the finding every row holds (the host of a host's log)
        # binds nothing in particular and opens no window.
        if len(rows) > 1:
            common = set.intersection(*bound.values()) if bound else set()
            bound = {i: b - common for i, b in bound.items()}
        # A name or a number every row holds (the host of a host's log, the
        # source of every record) picks no row: it is no match term here.
        # Known limit: a time is added above, before this filter, so a row
        # whose only other term was such a name still picks on its time;
        # that costs block room, not correctness.
        if len(rows) > 1:
            weak = {t for t in set().union(*(h for _i, h in hits)) if t.startswith(("name:", "num:"))
                    and sum(1 for _i, h in hits if t in h) == len(rows)} if hits else set()
            hits = [(i, h - weak) for i, h in hits if h - weak]
        byrow = dict(hits)
        whole = [f"  #{i + 1} {_witness(shown_rows[i], [_needle(v) for v in byrow.get(i, ())], sorted(bound.get(i, ())))}"
                 for i in range(len(rows))]
        other = " other" if fixed else ""
        matched = (f"{len(hits)} match the finding's{other} values" if hits
                   else f"Atlas's matcher matched none of the finding's{other} values")
        if fixed:
            matched = ("every row holds " + ", ".join(("event id " if v.startswith("eid:") else "")
                                                      + v.partition(":")[2] for v in sorted(fixed))
                       + f" (the filter); {matched}")
        # The call's share of the room: what is left over the calls still to
        # come, so a small call leaves what it does not use to the next.
        share = max(room - used, 0) // max(len(order) - k, 1)
        if sum(len(line) for line in whole) <= share:
            # A spill read only in part is shown whole as far as it was read:
            # never "all shown", which would license a count or an absence.
            shown_all = "; the rows read are shown" if cut else ", all shown"
            lines.append(f"{head}: {_rows_word(len(rows))}{cut}{shown_all}; {matched}{one}")
            lines += whole
            used += sum(len(line) for line in whole)
            continue
        # Over its share: every value keeps one witness (the rows holding the
        # most values first, and every row a shown quotation spans, since a
        # tool may cut a quoted line in two), then the rows holding the most
        # of the finding's values, then of its words; a row holding neither
        # is added only when nothing matched (the call's first rows). Shown
        # at their places, never more than the share.
        covered: set[str] = set()
        chosen: list[int] = []
        for i, h in sorted(hits, key=lambda x: (-len(x[1]), x[0])):
            if h - covered:
                chosen.append(i)
                covered |= h
        for q, ix in qmap.items():
            if f"quote:{q}" in covered:
                chosen += [i for i in ix if i not in chosen and i in byrow]
        rest = sorted((i for i in range(len(rows)) if i not in chosen and (i in byrow or bound.get(i))),
                      key=lambda i: (-len(byrow.get(i, ())), -len(bound.get(i, ())), i))
        if not chosen and not rest:
            rest = list(range(min(_HEAD_ROWS, len(rows))))
        # A record bound over several rows comes first: its lines holding a
        # value or stating the claim's minute, then the other rows that
        # cover a value, then its other lines; still never more than the
        # share, so a row outside the record never takes a bound line's room.
        inside = set(block)
        lead = [i for i in block if i in byrow or i in minute_rows]
        chosen = lead + [i for i in chosen if i not in inside]
        rest = [i for i in block if i not in lead] + [i for i in rest if i not in inside]
        out: dict[int, str] = {}
        spent = 0
        for i in chosen + rest:
            if spent + len(whole[i]) > share:
                continue        # a row too long for the share leaves it to the smaller rows after it
            out[i] = whole[i]
            spent += len(whole[i])
        used += spent
        lines.append(f"{head}: {_rows_word(len(rows))}{cut}; {matched}{one}; shown {len(out)} (the rows holding "
                     f"the most of the finding's values and words); {len(rows) - len(out)} not shown: the "
                     "evaluator's room")
        lines += [out[i] for i in sorted(out)]
    if not lines:
        return "(no call cited)"
    tool_calls = [e for e in getattr(log, "_entries", []) if isinstance(e, dict) and e.get("type") == "tool_call"]
    check = shown_values(finding_text, cited, hosts=hosts, host=host, case_dir=case_dir,
                         tool_calls=tool_calls, supporting_evidence=evidence or "")
    # What no cited row holds at all. The CONFIRMED check is stricter (a time
    # only in a row with the finding's values, an entity by its type's rule:
    # an address followed by a port is no match there); this line names only
    # what no row holds even as text, so it never denies a row the evaluator
    # sees. Known limit, the same way: a short value inside a longer one
    # (10.0.0.1 inside 10.0.0.12) is held as text and goes unnamed here,
    # while the CONFIRMED check still counts it unshown.
    unshown = [v for v in check["unshown"]
               if (v[3:] not in times_seen if v.startswith("ts:")
                   else v.startswith("quote:") or not any(v.partition(":")[2] in r for r in all_rows))]
    if unshown:
        lines.append("Atlas's matcher found no cited row holding: "
                     + "; ".join(("event id " if v.startswith("eid:") else "") + v.partition(":")[2]
                                 for v in unshown))
    for sentence in check["unsupported"][:2]:
        lines.append(f"Atlas found no complete cited search for: '{_visible(sentence[:160])}'")
    low = finding_text.casefold()
    advisory = []
    for n in sorted(names - names_seen):
        k = low.find(n)
        if k >= 0 and not _PROSE_HYPHEN_RE.fullmatch(finding_text[k:k + len(n)]):
            advisory.append(finding_text[k:k + len(n)])
    if advisory:
        lines.append("Names not matched in any cited row (advisory): " + "; ".join(advisory[:8]))
    return "\n".join(lines)


def showing_call(value: str, tool_calls: list[dict], *, case_dir=None) -> int:
    """The newest evidence call of the trace whose row shows ``value`` (an
    entity as claim_terms names it, or "quote:<words>"), 0 when none does:
    the call to cite for it."""
    kind, _, text = value.partition(":")
    for entry in reversed(evidence_calls(tool_calls)):
        if entry.get("success") is False or not has_output(entry):
            continue
        view = _view(entry)
        if kind == "quote":
            if quote_rows([text], view.rows):
                return int(entry.get("call_id") or 0)
            continue
        excluded, _hosts = _read_paths(entry, case_dir)
        # The per-value test of the status's split (_holds), newest call first.
        if any(_holds(value, i, view, excluded) for i in range(len(view.rows))):
            return int(entry.get("call_id") or 0)
    return 0


def _active_case_dir() -> str:
    """The case directory the execution log is writing, or ""."""
    try:
        from core.execution_log import log
        return str(log.case_dir() or "")
    except Exception:  # noqa: BLE001
        return ""


def _active_trace_dir() -> str:
    """The directory of the trace the execution log is writing, or "": it
    names the case without touching the disk."""
    try:
        from core.execution_log import log
        return str(log.trace_dir() or "")
    except Exception:  # noqa: BLE001
        return ""


def _active_case_hosts() -> list[str]:
    """The hosts of the case the execution log is writing, or none."""
    from core.forensic_citation import known_case_hosts
    return known_case_hosts(_active_case_dir() or None)


def citation_supports(statement: str, cited: list[dict], *, tool_calls: list[dict],
                      supporting_evidence: str = "", host: str = "", hosts=()) -> Optional[bool]:
    """Whether the cited calls support ``statement``.

    For a positive claim, True when a cited evidence call shows it by the
    row test (call_shows: a strong entity of the claim in one printed row,
    with one of the claim's minute times when it states any); None when the
    claim names nothing checkable, or when its cited calls left no output;
    False otherwise, a claim citing only outside lookups included. A
    statement the absence grammar flags is judged by rows first too, and by
    the absence branch only when no cited row shows it: True when a cited
    evidence call is the complete search
    that grounds it (absence_searches); False when its cited calls are cut
    short, about something else, or not evidence at all; None when the
    searches it cites left no recorded output to judge against. With
    ATLAS_CITATION_ROWS off the anchor test decides. Without
    ``hosts``, claim_terms reads the active case's hosts.
    """
    from core.evidence_resolver import _claim_anchors, _shares_anchor
    evidence = evidence_calls(cited)
    shown = [e for e in evidence if has_output(e)]
    node = {"statement": statement or ""}
    absence = is_absence_claim(statement)
    if _rows_on():
        # Rows first, then the absence branch: a statement the universal or
        # negative grammar flags is often a positive claim with a caveat
        # ("x.exe ran on CORP-WS01; no persistence was found"), and its rows
        # show the positive part.
        terms = claim_terms(statement, hosts, host=host)
        checkable = bool(terms["strong"]) or bool(terms["names"] and terms["times"])
        if checkable and any(call_shows(terms, e) for e in shown):
            return True
        if not absence:
            if not checkable:
                return None
            if not shown:
                from core.forensic_citation import external_lookup_entry
                return False if any(external_lookup_entry(e) and has_output(e) for e in cited) else None
            return False
    elif shown and _shares_anchor(" ".join(call_output_text(e) for e in shown),
                                  _claim_anchors(node)):
        return True
    if absence:
        # An absence demands its search, whether or not the claim names
        # identifiers. One whose citations are all the run's own words rests
        # on itself; one whose cited searches left no recorded output, or
        # that cites nothing at all, cannot be judged here, as for any claim.
        if absence_searches(statement, shown, tool_calls=tool_calls,
                            supporting_evidence=supporting_evidence):
            return True
        if not cited:
            return None      # nothing cited: lineage_required's question, not this one
        if not evidence:
            return False     # only the run's own words cited: no search behind it
        return None if not shown else False
    if not shown:
        # Lookups printed output, all of it restating what they were asked:
        # the claim's identifiers are unshown, not unjudgeable.
        from core.forensic_citation import external_lookup_entry
        if (any(external_lookup_entry(e) and has_output(e) for e in cited)
                and _claim_anchors(node, demanding=True)):
            return False
        return None
    if not _claim_anchors(node, demanding=True):
        return True
    return False


def shows_items(statement: str, cited: list[dict], *, hosts=(), host: str = "",
                case_dir=None) -> Optional[bool]:
    """Whether a cited evidence call shows the identifiers ``statement``
    names, its times and hosts aside: a strong entity of it in one printed
    row (call_shows with no minute and no host demanded). It splits a re-read
    of a finding under review that citation_supports refuses: True for the
    finding's own items with a detail changed (a time among them), a
    revision; False when none of them is in a row, or other values stand in
    their place, a refutation. None when the statement names no strong
    entity or no cited evidence call left output. Ceiling: one identifier in
    any row counts, whatever the row is about."""
    terms = claim_terms(statement, hosts, host=host)
    shown = [e for e in evidence_calls(cited) if has_output(e)]
    if not terms["strong"] or not shown:
        return None
    terms = {**terms, "times": set(), "hosts": set()}
    return any(call_shows(terms, e, case_dir=case_dir) for e in shown)


def calls_showing(statement: str, tool_calls: list[dict], *, exclude=(),
                  complete_only: bool = False, limit: int = 3,
                  supporting_evidence: str = "") -> list[dict]:
    """The calls in the trace that would support ``statement`` if cited,
    each ``{"call_id", "why"}``: for an absence claim the searches of its
    sources first, then for any claim the calls whose output shows its
    identifiers, newest first within each group. With ``complete_only`` a
    call the analyst saw only part of is left out - a universal or negative
    statement cannot rest on it (universal_from_truncated), so suggesting
    it sends the analyst into that refusal.

    The lead reads the claim as the verdict beside it does: a call is named
    only when citation_supports accepts it cited alone, and with the row
    test on a positive statement's candidates are the calls whose rows show
    it (locate, over the whole trace), not the calls whose output holds one
    of its identifiers somewhere.
    """
    from core.entities import artifact_tokens
    from core.evidence_resolver import _claim_anchors
    from core.execution_log import searched_head
    from .lineage_relevance import entry_text
    skip = {int(c) for c in exclude if c is not None}
    pool = [e for e in evidence_calls(tool_calls[-300:])
            if e.get("success") is not False and has_output(e)
            and int(e.get("call_id") or 0) not in skip
            and not (complete_only and not complete_view(e))]
    out: list[dict] = []
    seen: set[int] = set()

    def _add(e: dict, why: str) -> bool:
        cid = int(e.get("call_id") or 0)
        if cid in seen:
            return False
        seen.add(cid)
        if citation_supports(statement, [e], tool_calls=tool_calls,
                             supporting_evidence=supporting_evidence) is not True:
            return False
        out.append({"call_id": cid, "why": why})
        return len(out) >= limit

    if is_absence_claim(statement):
        grounding = absence_grounding(statement, supporting_evidence, tool_calls)
        if grounding:
            what = grounding["category"].lower().replace("_", "/")
            for e in reversed(searches_of(grounding, pool, statement or "", _active_case_dir() or None)):
                if _add(e, f"searched the {what} sources"):
                    return out
        described = artifact_tokens(f"{statement} {supporting_evidence or ''}")
        if described:
            for e in reversed(pool):
                shared = described & artifact_tokens(entry_text(searched_head(e)))
                if shared and _add(e, "read " + ", ".join(sorted(shared)[:3])):
                    return out
    if _rows_on():
        whole = [e for e in evidence_calls(tool_calls)
                 if e.get("success") is not False and has_output(e)
                 and not (complete_only and not complete_view(e))]
        by_id = {int(e.get("call_id") or 0): e for e in whole}
        terms = claim_terms(statement)
        case_dir = _active_case_dir() or None
        # Every located call is a candidate, best first: the verdict in _add
        # is what limits the lead, so a refused first candidate never hides
        # an accepted later one.
        for cid in locate(statement, whole, exclude=skip, limit=len(whole), case_dir=case_dir):
            hit = call_shows(terms, by_id[cid], case_dir=case_dir) or {}
            shown = (sorted(str(v).split(":", 1)[-1] for v in hit.get("strong") or ())
                     + sorted(hit.get("names") or ()) + sorted(hit.get("times") or ()))
            if _add(by_id[cid], "shows " + ", ".join(shown[:5])):
                break
        if not is_absence_claim(statement):
            return out
    anchors = _claim_anchors({"statement": statement or ""})
    if not anchors:
        return out
    for e in reversed(pool):
        low = call_output_text(e).lower()
        shared = sorted(a for a in anchors if a in low)
        if shared and _add(e, "shows " + ", ".join(shared[:5])):
            break
    return out

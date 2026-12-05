"""Gate: a record naming the finding it replaces (``supersedes=``) names a
standing finding of this run, on the same host.

The trace cannot be edited, so a finding changes its tier or gains ATT&CK
techniques by being recorded again. Named, the new record replaces the
finding (its claim is superseded by the new one) instead of standing beside
it as a second finding. The name is a claim id ("C0012") or the finding's
call id ("123", "#123"). The resolved trace entry is left on the context
(``supersedes_entry``) for record_finding; a name that resolves to no
standing finding, or to one on another host, is refused with the standing
findings named. A record that moves the named finding to the host its
cited calls read, none of them having read a host it names, corrects that
finding (_host_corrected) and is not refused for its host.

A name replaces the same finding recorded again, not whatever it points
at: when the record's words do not restate the named finding (the
near-duplicate guard's relation, negation ignored, since a correction may
negate), the name is not applied. The entry is left as
``supersedes_beside`` and the record stands beside the named finding, which
keeps its indicators, recommendations and answers; record_finding says so
and names the way to retire it. Four exceptions replace by name as before:
the guard switched off; a named finding under review, whose replacement
states what a re-read shows, in other words; a named finding whose
cited calls do not show it (the report check's reader), whose replacement
lowers it to a limitation or states what the calls show, in other words;
and a named finding some of whose cited calls read only hosts it does not
name (record_finding's cited_hosts line), whose replacement cites exactly
its other calls (_host_narrowed): it drops the flagged rows and what they
stated, and the other host's record is another finding.
The checks that flag a finding name it for exactly that record. A fifth:
a named finding an open review point asks to reword (WORDING, not
declined), whose replacement passes the evidence key over that finding's
own calls (wording_key: the calls the analyst cited for the findings on
its chain before the review, never the record's): it asserts at least one
identifier, every identifier it asserts is in those calls' rows, its
absence sentences deny only what the finding stated, and it names one of
the finding's identifiers those rows hold. The record's citations decide
nothing: the words are what the review asked about, the finding's calls
are what it read. The point stays open for the next review
(``supersedes_point``); a record that fails the key stands beside, and
record_finding names the key it failed, unless it is the claim again on
those calls (review_copy: every value they show is the claim's, and no
row or read of its own shows what it adds): that record is refused
(review_point_copy) with where the point stands, so the claim never
stands twice. Before all of these: a record that states no value beyond a
standing claim the point's text names, which passes the key as the hand
revision, is that claim again (hand_target, ``supersedes_hand``):
record_finding hands the named claim to it and mints nothing, so the
correction never stands twice either.

A named finding under review is replaced only when the reads the record
cites, made after the review was raised, show the identifiers it names,
times aside: a read with none of them, or
other values in their place, shows it wrong, and the record is refused with
the withdrawal, since a replacement would hand the refuted finding's
indicators and question links to the belief that refutes it
(_refuted_under_review).

A claim under review that no finding entry of this trace carries is a
belief of an earlier run: the graph outlives a start that clears the
trace, and the reviews a start raises are on exactly those beliefs. Named
by its claim id it is replaced like any finding under review; its entry is
built from the graph node (_review_claim) and carries the claim id and no
call id, since its finding call belongs to another trace. A claim of an
earlier run that is not under review is not replaced by name, except the
one below.

A claim an answer below the answer floor rests on (the id the
confirm-or-correct note names: core.investigation_tasks.weak_bases), of
this trace or an earlier run, is named by a record that confirms that
answer in its own words: left as ``supersedes_weak`` (its claim id), and
record_finding replaces it when the structure agrees with the name
(core.investigation_tasks.replace_weak_answer), else says why not and the
claim stands. Recorded again in its words in the trace that holds it, it
is replaced as any named finding is. A record that names nothing replaces
nothing."""
from __future__ import annotations

import json
import re


def _norm(value) -> str:
    return " ".join(str(value or "").split()).lower()


def _standing(log) -> list[dict]:
    from core.claim_graph import asserted_finding_entries
    case_dir = log.case_dir() if hasattr(log, "case_dir") else None
    return asserted_finding_entries(
        [e for e in (getattr(log, "_entries", None) or []) if e.get("type") == "finding"], case_dir)


def resolve(name: str, log) -> dict | None:
    """The standing finding entry ``name`` names, or None."""
    raw = str(name or "").strip().lstrip("#").strip()
    if not raw:
        return None
    entries = _standing(log)
    if raw.isdigit():
        return next((e for e in entries if int(e.get("call_id") or 0) == int(raw)), None)
    try:
        from core.claim_graph import load_graph
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        nodes = (load_graph(case_dir).get("nodes") or {}) if case_dir else {}
    except Exception:  # noqa: BLE001 - no graph, no claim id to resolve
        return None
    node = next((n for n in nodes.values() if isinstance(n, dict)
                 and str(n.get("id") or "").casefold() == raw.casefold()), None)
    if not node or node.get("kind") != "claim":
        return None
    ids = {node.get("source_finding_call_id"), *(node.get("merged_finding_call_ids") or [])}
    return next((e for e in entries if e.get("call_id") in ids), None)


def _review_claim(name: str, log) -> dict | None:
    """The claim under review ``name`` names, as the entry record_finding
    replaces, when no finding entry of this trace carries it (resolve found
    none): identified by ``claim_id``, with no ``call_id``."""
    raw = str(name or "").strip().lstrip("#").strip()
    try:
        from core.claim_graph import load_graph
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        nodes = (load_graph(case_dir).get("nodes") or {}) if case_dir and raw else {}
    except Exception:  # noqa: BLE001 - no graph, no claim id to resolve
        return None
    node = next((n for n in nodes.values() if isinstance(n, dict)
                 and str(n.get("id") or "").casefold() == raw.casefold()), None)
    if not node or node.get("kind") != "claim" or node.get("status") != "needs_review":
        return None
    return {"type": "finding", "claim_id": str(node["id"]), "call_id": None,
            "description": str(node.get("statement") or ""), "host": str(node.get("host") or ""),
            "confidence": str(node.get("confidence") or "")}


def _weak_claim(name: str, entry: dict | None, log) -> dict | None:
    """The claim ``name`` names (through ``entry`` when this trace holds
    it) when an answer below the answer floor rests on it, as the entry
    record_finding replaces: identified by ``claim_id``, with no ``call_id``.
    A conclusion named is read as the basis that sets its tier (the id its
    note gives with it, "set by its basis C0002"): a record replaces no
    conclusion, and the structure knows which claim the answer rests on."""
    try:
        from core.claim_graph import load_graph
        from core.investigation_tasks import weak_bases
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        nodes = (load_graph(case_dir).get("nodes") or {}) if case_dir else {}
        raw = str(name or "").strip().lstrip("#").strip().casefold()
        node = (_claim_of(entry, log) if entry is not None else
                next((n for n in nodes.values() if isinstance(n, dict)
                      and str(n.get("id") or "").casefold() == raw), None))
        if node and node.get("kind") == "conclusion":
            node = nodes.get(str((node.get("tier_bound") or {}).get("by") or ""))
        if not node or not raw or str(node.get("id")) not in weak_bases(case_dir, nodes):
            return None
    except Exception:  # noqa: BLE001 - no graph or tasks, no weak answer to name
        return None
    return {"type": "finding", "claim_id": str(node["id"]), "call_id": None,
            "description": str(node.get("statement") or ""), "host": str(node.get("host") or ""),
            "confidence": str(node.get("confidence") or "")}


def _standing_line(log) -> str:
    entries = _standing(log)[-8:]
    if not entries:
        return "this run has no standing finding"
    return "standing findings: " + "; ".join(
        f"#{e.get('call_id')} '{' '.join(str(e.get('description') or '').split())[:60]}'"
        for e in entries)


def _refuse(ctx, error: str) -> dict:
    return {"success": False, "gate": "supersedes_target", "error": error,
            "description": ctx.description, "confidence": ctx.confidence}


def check(ctx) -> dict | None:
    name = str(getattr(ctx, "supersedes", "") or "").strip()
    if not name:
        return None
    entry = resolve(name, ctx.log)
    review = _review_claim(name, ctx.log) if entry is None else None
    if review is not None:
        entry = review
    weak = _weak_claim(name, entry, ctx.log)
    if entry is None:
        entry = weak
    if entry is None:
        conclusion = ""
        try:
            from core.conclusion_door import door_on
            if door_on() and re.match(r"(?i)^N\d{4,6}$", name):
                conclusion = (f" {name.upper()} is a conclusion: revise it with "
                              f"claim.promote_conclusion(supersedes={name.upper()}).")
        except Exception:  # noqa: BLE001
            conclusion = ""
        return _refuse(ctx, (
            f"supersedes={name!r} names no standing finding of this run. Pass the claim id "
            f"(C0012) or the call id record_finding returned for the finding this record "
            f"replaces; {_standing_line(ctx.log)}" + conclusion))
    mine, theirs = _norm(getattr(ctx, "host", "")), _norm(entry.get("host"))
    if mine and theirs and mine != theirs and not _host_corrected(mine, entry, ctx.log):
        return _refuse(ctx, (
            f"supersedes={name!r} names a finding on host {entry.get('host')}, and this record "
            f"is on {getattr(ctx, 'host', '')}: a finding on another host is another finding. "
            "Record this one without supersedes="))
    refuted = _refuted_under_review(ctx, entry)
    if refuted:
        return _refuse(ctx, refuted)
    if weak is not None:
        ctx.supersedes_weak = weak["claim_id"]
    # The record is the hand of the named claim to the standing claim its
    # wording point names: record_finding hands it over instead of minting a
    # second copy, before any words or key rule (a copy refusal included)
    # reads the record as a claim of its own.
    hand = None if weak is not None else hand_target(
        ctx.log, entry, str(getattr(ctx, "description", "") or ""),
        str(getattr(ctx, "host", "") or entry.get("host") or ""),
        cited=[*(getattr(ctx, "analyst_call_ids", None) or []), *(getattr(ctx, "input_call_ids", None) or []),
               getattr(ctx, "linked_call_id", 0)])
    if hand is not None:
        ctx.supersedes_entry, ctx.supersedes_hand, ctx.supersedes_point = entry, hand, hand["point"]
        return None
    # A weak claim of an earlier run is named only through the check.
    if review is not None or (entry is not weak and _same_words(ctx, entry)):
        ctx.supersedes_entry = entry
        return None
    if weak is not None:
        return None     # record_finding checks the name (replace_weak_answer)
    claim = _claim_of(entry, ctx.log) or {}
    point = _wording_point(ctx.log, str(claim.get("id") or ""))
    # A claim re-recorded after the review that points at it is judged by
    # the key alone: its own citations are the re-record's choice, so "its
    # cited calls do not show it" would let a record citing a decoy read
    # make the decoy's way in (_miscited), and so would "the record keeps
    # the cited calls of its host" (_host_narrowed, which reads the same
    # citations). The claim the review read keeps the order: wholly
    # miscited, no correction could pass the key; a real narrowing of a
    # re-record passes the key anyway (its identifiers are in those rows).
    rerecorded = point is not None and str(claim.get("id") or "") != str(
        (point.get("source_ref") or {}).get("finding") or "")
    if claim.get("status") == "needs_review" or (
            not rerecorded and (_miscited(entry, ctx.log) or _host_narrowed(ctx, entry))):
        ctx.supersedes_entry = entry
        return None
    beside = {"name": name, "call_id": entry.get("call_id"), "claim_id": str(claim.get("id") or ""),
              "description": str(entry.get("description") or "")}
    if point is not None:
        key = point_key(ctx.log, point, str(getattr(ctx, "description", "") or ""),
                        host=str(getattr(ctx, "host", "") or entry.get("host") or ""))
        if key["ok"]:
            ctx.supersedes_entry = entry
            ctx.supersedes_point = point["call_id"]
            return None
        copy = _copy_refusal(ctx, entry, claim, {**key, "id": point["call_id"]})
        if copy is not None:
            return copy
        beside["point"] = {**key, "id": point["call_id"]}
    ctx.supersedes_beside = beside
    return None


def _copy_refusal(ctx, entry: dict, claim: dict, key: dict) -> dict | None:
    """The refusal of a record that is its named claim again on the point's
    calls (review_copy), or None. Own evidence is a call the analyst cited
    (ctx.analyst_call_ids, its linked call among them) outside the point's
    calls: a call Atlas located or auto-filled is no reading of the
    analyst's."""
    try:
        from tools.misc import _not_applied
        log = ctx.log
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        by = log.index().by_call_id or {}
        x = set(key.get("calls") or [])
        own = [int(c) for c in dict.fromkeys(getattr(ctx, "analyst_call_ids", None) or [])
               if c and int(c) not in x and int(c) in by]
        live = str(claim.get("statement") or entry.get("description") or "")
        if not review_copy(str(getattr(ctx, "description", "") or ""), live, key, [by[c] for c in own],
                           host=str(getattr(ctx, "host", "") or entry.get("host") or ""), case_dir=case_dir):
            return None
        lost = _not_applied(entry, getattr(ctx, "confidence", ""), getattr(ctx, "mitre_techniques", None))
        text = review_copy_text(key, str(claim.get("id") or ""), own, lost)
    except Exception:  # noqa: BLE001 - no judgement, the record stands beside
        return None
    from core.work_order import REVIEW_POINT_COPY
    return {**_refuse(ctx, text), "detail_gate": REVIEW_POINT_COPY, "point_id": key.get("id")}


def review_copy(statement: str, live: str, key: dict, own: list[dict], *, host: str = "", case_dir=None) -> bool:
    """Whether a record that failed a wording point's key (``key``,
    point_key) is the live claim ``live`` again on the point's calls: it
    failed K1; the values of it the point's calls hold are some, and all
    asserted by the live claim; every value it denies the live claim names
    (a denial of the claim's own value is the correction the point asks
    for, no new fact: K2's rule); it adds no entity, time or number to the
    live claim (_adds_to); and no call among ``own`` (the record's own
    reads outside the point's calls) holds any of its values. What it adds
    is then only what no row shows, and standing beside it would leave the
    claim, or its correction, twice. A record citing nothing, or a read
    that holds none of its values, is read on the point's calls.

    Ceilings: a point with no calls behind its claim never yields a copy
    (nothing is shown, so nothing is all the claim's); a re-read of the
    point's rows through another call is own evidence by its call id and
    stands beside; copies already standing in a graph (a resumed run)
    stay."""
    if key.get("key") != "K1" or not key.get("shown"):
        return False
    from tools._gates.citation_support import items_held, key_values
    said, gone = key_values(live, host=host, skip_hosts=set(key.get("skip") or ()))
    if not set(key["shown"]) <= set(said) or not set(key.get("denied") or ()) <= set(said) | set(gone):
        return False
    if _adds_to(statement, live):
        return False
    return not items_held([*key.get("asserted", ()), *key.get("denied", ())], own, case_dir=case_dir)


def _adds_to(statement: str, live: str) -> bool:
    """core.entities.adds_information read against the live claim's text.
    A number of the record is the claim's when the claim states it, when it
    stands inside a number the claim states as a run of whole parts with a
    separator in it (a time inside the claim's range or without its
    seconds, an address without its port), or when it joins two numbers
    the claim states whole (an address and the port the claim names apart,
    two times into a range): a reword that writes the claim's value less
    precisely, or cut otherwise, adds nothing. A join takes whole numbers
    only, never two bare counts, and never a bare count as one more part
    of a number that already uses that separator: a piece of the claim's
    date or time, or two of its counts, would otherwise make a new date
    or time ("2031-03-12" from "2031-03-04" and "12 files", "12:12",
    "10:02:12" from "10:02") the claim's, and the record that corrects it
    would be refused as a copy.
    Limit: a bare number counts only whole, since a count would match the
    parts of the claim's times and addresses, so "port 443" beside the
    claim's "203.0.113.9:443" reads as new and the record stands beside."""
    from core.entities import NUMBER_RE, discriminative, domains_in, extract
    if discriminative(extract(statement)) - discriminative(extract(live)) or domains_in(statement) - domains_in(live):
        return True
    said = set(NUMBER_RE.findall(live or ""))

    def joins(a: str, sep: str, b: str) -> bool:
        if a not in said or b not in said or (a.isdigit() and b.isdigit()):
            return False
        return not ((a.isdigit() and sep in b) or (b.isdigit() and sep in a))

    def stated(v: str) -> bool:
        if v in said or (not v.isdigit() and re.search(rf"(?<!\d){re.escape(v)}(?!\d)", live or "")):
            return True
        return any(joins(v[:m.start()], m.group(), v[m.end():]) for m in re.finditer(r"\D", v))

    return not all(stated(v) for v in NUMBER_RE.findall(statement or ""))


def review_copy_text(key: dict, claim: str, own: list, lost: str = "") -> str:
    """The copy refusal: the values no row of the point's calls shows, the
    one way such a value is recorded (another read, without supersedes=),
    where the point stands (key["next"]) and, when the record asked for
    more than the claim holds, what was not applied. No withdrawal: on the
    claim's own calls a copy cannot show it wrong, and its denial of a
    value the claim names is the correction key["next"] records."""
    from core.work_order import _value_text
    ids = ", ".join(str(c) for c in key.get("calls") or [])
    values = list(key.get("values") or [])
    cited = (f", and call{'s' if len(own) > 1 else ''} {', '.join(str(c) for c in own)}, which it cites, "
             f"show{'' if len(own) > 1 else 's'} none of its values") if own else ""
    out = (f"Not recorded: {claim} has an open reviewer correction (P{key.get('id')}), and on the rows of calls {ids} "
           f"this record names no value {claim} does not name; no row of those calls shows "
           f"{_value_text(values)}{cited}. If a read other than calls {ids} shows {'them' if len(values) > 1 else 'it'}, "
           f"record that fact citing that read, without supersedes=. {key.get('next')}.")
    if lost:
        them = "them" if " and " in lost or "techniques" in lost else "it"
        out += f" Not applied: {lost}" + ("." if key.get("owed") else
                                           f"; a record in {claim}'s words with supersedes={claim} carries {them}.")
    return out


def _wording_point(log, claim_id: str) -> dict | None:
    """The open, undeclined wording point on ``claim_id`` as it stands now
    (core.work_order.wording_point_of), or None."""
    if not claim_id:
        return None
    try:
        from core.work_order import wording_point_of
        return wording_point_of(log, log.case_dir() if hasattr(log, "case_dir") else None, claim_id)
    except Exception:  # noqa: BLE001 - no point, the standing rules
        return None


def point_key(log, point: dict, statement: str, *, host: str = "", also: str = "") -> dict:
    """The evidence key a record in other words passes to replace the claim a
    wording point asks to reword (wording_key), over the point's calls
    (core.work_order.point_calls) and the statements the review read
    (core.work_order.chain_statements). ``also``: a standing claim offered
    as the revision by hand; its own cited calls from finding entries
    recorded before the review that raised the point (point_calls' cutoff)
    join the key's calls, so a claim the review could have read is judged
    on its own reads too. A claim recorded after the point adds none: what
    it cites is any read made after the review."""
    from core.work_order import (
        _load_graph,
        chain_statements,
        point_call_entries,
        point_calls,
        point_next,
    )
    case_dir = log.case_dir() if hasattr(log, "case_dir") else None
    graph = _load_graph(case_dir)
    ref = point.get("source_ref") or {}
    calls = point_calls(log, graph, ref)
    if also:
        calls += [c for c in point_calls(log, graph, {"finding": also, "call_id": ref.get("call_id")})
                  if c not in calls]
    out = wording_key(statement, chain_statements(graph, ref),
                      point_call_entries(log, calls), host=host, case_dir=case_dir)
    if also and out.get("key") == "K3" and _point_names(point, graph, also):
        # K3 asks for a fact of the claim in the record; a hand revision the
        # point's own text names ("contradicted by C0012 ... supersede") is
        # tied by the review's reading, whatever its shared facts are typed
        # as (a service name is typed as none). Only a claim that stood when
        # the review wrote the point can be named in it.
        out = {"ok": True, "key": "", "values": []}
    nxt, owed = point_next(point, graph, log)
    return {**out, "calls": calls, "claim": str(ref.get("finding") or ""), "next": nxt, "owed": owed}


def _named_ids(point: dict, graph: dict) -> list[str]:
    """The current claims the point's text (its work item's ``why``) names,
    in order (core.review_rulings.claim_refs; "C1/C2" read as two ids)."""
    from core.review_rulings import claim_refs, claim_rows
    return claim_refs(str(point.get("why") or "").replace("/", " "), claim_rows(graph))


def _point_names(point: dict, graph: dict, claim_id: str) -> bool:
    """Whether the point's text names ``claim_id`` (_named_ids)."""
    return str(claim_id).casefold() in {r.casefold() for r in _named_ids(point, graph)}


def _source_only(values, calls: list[dict], case_dir=None) -> set[str]:
    """Those of ``values`` that name one of ``calls`` itself and that no row
    of them holds: a file it read, a folder on that path or its tool
    (citation_support rows_holding's ``read``, _source_words), the evidence
    log a read table was parsed from (source_named). Saying where the rows
    are from states no value (wording_key's K1 reads it the same way)."""
    from tools._gates.citation_support import (
        _NO_TERMS, _source_words, evidence_calls, has_output, rows_holding, source_named)
    vals = sorted(set(values or ()))
    named, held = set(source_named(vals, calls, case_dir=case_dir)), set()
    for e in evidence_calls(calls) if vals else ():
        if e.get("success") is False or not has_output(e):
            continue
        got = rows_holding(vals, e, terms=_NO_TERMS, case_dir=case_dir)
        held |= {v for vs in got["rows"].values() for v in vs}
        words = _source_words(e, case_dir)
        named |= set(got["read"]) | {v for v in vals if v.startswith("name:") and v[5:] in words}
    return named - held


def _text_cells(row: str) -> tuple[str, list[str]]:
    """``(delimiter, fields)`` of a tab, comma or pipe separated text row,
    else ``("", [])``."""
    from tools._gates.citation_support import _TEXT_DELIMS, _split_cells
    delim = next((d for d in _TEXT_DELIMS if d in row), "")
    return delim, (_split_cells(row, delim) if delim else [])


def _row_cells(row: str) -> list[str]:
    """The whole cells of a printed row: a JSON row's scalar values, else a
    tab, comma or pipe separated row's fields. A row with none of those (a
    whitespace-aligned listing, prose without one) gives none: its words are
    not cells. Prose with a comma, tab or pipe is split on it and its parts
    are read as cells: a part the record names and the standing claim does
    not keeps the record recorded, never handed."""
    if row[:1] in "{[":
        try:
            got = json.loads(row)
        except ValueError:
            got = None
        if isinstance(got, (dict, list)):
            vals = got.values() if isinstance(got, dict) else got
            return [str(v).strip() for v in vals if not isinstance(v, (dict, list))]
    return _text_cells(row)[1]


def _header_row(rows: list[str], i: int) -> bool:
    """Whether ``rows[i]`` is the header line of a delimited text table, its
    cells column labels, not values: the first row of a run split by one
    delimiter into the same number (2+) of cells, none of its cells a time,
    an object or a count (core.entities discriminative, count_scope
    numbers), and the next row holds one in a column where ``rows[i]`` has a
    non-empty cell. A data row of an evidence table holds its time, id or
    path in the columns its next row does; a label never does. key_values's
    name kind is not asked: it reads labels with digits (SHA1,
    PayloadData1) as names. JSON rows carry no header. Limit: a headerless
    first row with no such cell above a row that has one is read as labels;
    a header above a data row with no such cell is read as values."""
    from core.count_scope import numbers
    from core.entities import discriminative, extract
    delim, cells = _text_cells(rows[i])
    if len(cells) < 2 or i + 1 >= len(rows) or any(r[:1] in "{[" for r in rows[i:i + 2]):
        return False
    nxt = _text_cells(rows[i + 1])
    prev = _text_cells(rows[i - 1]) if i else ("", [])
    if (nxt[0], len(nxt[1])) != (delim, len(cells)) or (prev[0], len(prev[1])) == (delim, len(cells)):
        return False

    def valued(c: str) -> bool:
        return bool(discriminative(extract(c)) or numbers(c))
    return not any(map(valued, cells)) and any(h and valued(n) for h, n in zip(cells, nxt[1]))


def _cells_added(statement: str, standing: str, calls: list[dict], host: str = "") -> set[str]:
    """The untyped values ``statement`` states and ``standing`` does not,
    read off the evidence: a whole cell of a row of ``calls`` (_row_cells)
    that ``statement`` names as a word and ``standing`` does not, of three
    characters or more, that no extractor types (the typed ones are
    _adds_value's other tests). A service, task or key name a row shows is
    a value by that row; a text table's header line (_header_row) holds
    labels, no value. Limit: a name only a free-text row shows is not
    read."""
    from core.count_scope import numbers
    from core.entities import discriminative, extract
    from tools._gates.citation_support import _name_in, call_rows, evidence_calls, has_output, key_values
    said, theirs = statement.casefold(), standing.casefold()
    out: set[str] = set()
    seen: set[str] = set()
    for e in evidence_calls(calls):
        if e.get("success") is False or not has_output(e):
            continue
        rows = call_rows(e)
        for i, row in enumerate(rows):
            named = [(cell, cell.casefold()) for cell in _row_cells(row)]
            named = [(cell, c) for cell, c in named if len(c) >= 3 and c not in seen
                     and c in said and _name_in(c, said) and not _name_in(c, theirs)]
            if not named or _header_row(rows, i):
                continue
            for cell, c in named:
                seen.add(c)
                if not any(key_values(cell, host=host)) and not discriminative(extract(cell)) and not numbers(cell):
                    out.add(c)
    return out


def _adds_value(statement: str, standing: str, was: set[str], host: str = "", calls: list[dict] = (),
                case_dir=None) -> bool:
    """Whether ``statement`` states a value ``standing`` does not: an
    identifier the key reads (citation_support.key_values), an object or a
    time (core.entities discriminative, domains), a count
    (core.count_scope.numbers), an untyped value a row of ``calls`` shows
    (_cells_added); or denies a value outside ``was`` (the pointed claim's)
    or one ``standing`` asserts. A value that only names one of ``calls``
    (its file, folder, tool or source log: _source_only) is where the rows
    are from, no value. Limit: a word no extractor types and no row of
    ``calls`` holds as a cell is not read."""
    from core.count_scope import numbers
    from core.entities import discriminative, domains_in, extract
    from tools._gates.citation_support import key_values
    said, denied = key_values(statement, host=host)
    theirs, _gone = key_values(standing, host=host)
    extra = (set(said) - set(theirs)) | (discriminative(extract(statement)) - discriminative(extract(standing)))
    if extra and calls:
        extra -= _source_only(extra, list(calls), case_dir)
    return bool(extra or set(denied) - was or set(denied) & set(theirs)
                or set(domains_in(statement)) - set(domains_in(standing))
                or numbers(statement) - numbers(standing)
                or (calls and _cells_added(statement, standing, list(calls), host)))


def hand_target(log, entry: dict, statement: str, host: str = "", cited=()) -> dict | None:
    """{"old", "new", "point"} when a record naming ``entry``'s finding is
    that claim's hand to a standing claim, else None: an open wording point
    on the claim (``old``) names a current claim on the record's host in its
    text (``new``, _named_ids: the review's reading ties the two), ``new``
    passes the point's key as a hand revision (point_key with ``also``),
    and the record states no value ``new`` does not (_adds_value), read on
    the point's calls, all of ``new``'s own and the record's ``cited``
    calls. The record would stand as a second copy of ``new``;
    record_finding hands ``old`` to it as claim.supersede(old_id, new_id)
    does."""
    try:
        old = str((_claim_of(entry, log) or {}).get("id") or "")
        point = _wording_point(log, old)
        if point is None:
            return None
        from core.claim_graph import get_node, is_current_belief
        from core.work_order import _load_graph, chain_statements, point_call_entries, point_calls
        from tools._gates.citation_support import key_values
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        graph = _load_graph(case_dir)
        was: set[str] = set()
        for text in chain_statements(graph, point.get("source_ref") or {}):
            a, d = key_values(text, host=host)
            was |= set(a) | set(d)
        for new in _named_ids(point, graph):
            node = get_node(graph, new) or {}
            if (new.casefold() == old.casefold() or node.get("kind", "claim") != "claim"
                    or not is_current_belief(node) or (host and _norm(node.get("host")) != _norm(host))):
                continue
            key = point_key(log, point, str(node.get("statement") or ""), host=str(node.get("host") or host),
                            also=new)
            if not key["ok"]:
                continue
            ids = [*key["calls"], *point_calls(log, graph, {"finding": new}), *(int(c) for c in cited if c)]
            if not _adds_value(statement, str(node.get("statement") or ""), was, host,
                               point_call_entries(log, list(dict.fromkeys(ids))), case_dir):
                return {"old": old, "new": str(node.get("id") or new), "point": point["call_id"]}
    except Exception:  # noqa: BLE001 - no hand, the standing rules
        return None
    return None


def wording_key(statement: str, old: list[str], calls: list[dict], *, host: str = "", case_dir=None) -> dict:
    """Whether ``statement`` corrects the claim stated as ``old`` (the chain's
    statements the review read) on the evidence of ``calls`` (the finding's own):
    {"ok", "key" (the first key failed), "values"}. K4: it asserts an
    identifier outside its absence sentences (a denial alone asserts
    nothing to hand the claim's rows to); K1: every identifier it asserts
    (citation_support.key_values: entities, names, other hosts) is in a row
    of those calls or names such a call itself (items_held: a file it read,
    a folder on that file's path, its tool; a record that says where its
    rows are from states no value of its own by that); K2: its absence
    sentences and negated clauses deny only identifiers the claim stated (a
    new fact must not ride in a denial); K3: it names an identifier or artifact of the claim
    those calls hold (a fact about something else is another finding).
    Presence, never meaning; times are not asked (a correction often fixes
    one). Limit: what no extractor types (a registry key, a service, a task,
    a group name) is no identifier, so a new fact of that kind tied to a
    shown file passes."""
    from core.entities import artifact_tokens
    from tools._gates.citation_support import call_hosts, items_held, key_values, source_named
    skip = call_hosts(calls, case_dir)
    asserted, denied = key_values(statement, host=host, skip_hosts=skip)
    was: set[str] = set()
    arts_old: set[str] = set()
    for text in old:
        a, d = key_values(text, host=host, skip_hosts=skip)
        was |= set(a) | set(d)
        arts_old |= {f"name:{t.lower()}" for t in artifact_tokens(text)}
    arts = {f"name:{t.lower()}" for t in artifact_tokens(statement)} & arts_old
    held = items_held([*asserted, *denied, *arts], calls, case_dir=case_dir)
    if not asserted:
        return {"ok": False, "key": "K4", "values": []}
    # The evidence file behind a parsed table counts as shown (K1) but
    # never ties the record to the claim (K3): every read of the table
    # names it, whatever fact of it a record states.
    sourced = held | source_named([v for v in asserted if v not in held], calls, case_dir=case_dir)
    missing = [v for v in asserted if v not in sourced]
    if missing:
        # What review_copy reads: the record's values and those the rows
        # hold, under the key's own host reading.
        return {"ok": False, "key": "K1", "values": missing, "asserted": list(asserted), "denied": list(denied),
                "shown": [v for v in asserted if v in sourced], "skip": sorted(skip)}
    extra = [v for v in denied if v not in was]
    if extra:
        return {"ok": False, "key": "K2", "values": extra}
    tie = sorted(((set(asserted) | set(denied)) & was & held) | (arts & held))
    if not tie:
        return {"ok": False, "key": "K3", "values": []}
    return {"ok": True, "key": "", "values": tie}


def _refuted_under_review(ctx, entry: dict) -> str:
    """The refusal for a record that would replace a named finding under
    review whose re-read shows it wrong, or "". A replacement keeps the old
    finding's typed indicators and question links (claim_graph._supersede),
    so it is applied only when the record's cited calls show the identifiers
    the old statement names, times aside (citation_support.shows_items: a
    revision), or the statement names no identifier to judge by; a record
    that cites no evidence call with output is refused when it does. Exempt
    by structure: a recount review whose cited calls hold a failed read of a
    recounted image and no successful one, the limitation recorded again.
    That failed read settles a recount review whatever its time, by
    claim_tools.revalidate's own condition over the same calls: a recount
    corrects how the trace is counted, the evidence is unchanged.

    Judged otherwise are the calls the analyst cited (ctx.analyst_call_ids;
    the lineage ids only when it cited none, as universal_from_truncated
    reads them) made after the review was raised
    (claim_tools.made_before_review, the re-validation's own test). The ids
    Atlas infers follow the artifacts the words name, and a refutation
    names the refuted items in negation, so inference hands it the read
    that showed them; a read made before the review shows the evidence as
    it was."""
    try:
        from core.claim_graph import get_node, load_graph, refuted_exit
        from tools._gates.citation_support import (
            claim_terms, evidence_calls, has_output, shows_items)
        from tools.claim_tools import made_before_review
        log = ctx.log
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        node = (get_node(load_graph(case_dir), entry["claim_id"]) if entry.get("claim_id") and case_dir
                else _claim_of(entry, log))
        if not node or node.get("status") != "needs_review":
            return ""
        by = log.index().by_call_id or {}
        ids = [c for c in (getattr(ctx, "analyst_call_ids", None) or []) if c] or [
            c for c in [*(getattr(ctx, "input_call_ids", None) or []), getattr(ctx, "linked_call_id", 0)] if c]
        calls = [by[c] for c in dict.fromkeys(ids) if c in by]
        stale = made_before_review(node, calls)
        cited = [e for e in calls if e.get("call_id") not in stale]
        recounted = list((node.get("invalidated_by") or {}).get("recounted") or [])
        if recounted and case_dir:
            from core.coverage_ledger import image_reads
            reads, failed = image_reads(case_dir, calls, recounted)
            if failed and not reads:
                return ""
        statement, host = str(node.get("statement") or ""), str(node.get("host") or "")
        items = sorted(e.split(":", 1)[1] for e in claim_terms(statement, host=host)["strong"])
        shown = [e for e in evidence_calls(cited) if has_output(e)]
        if items and not shown:
            cid = str(node.get("id"))
            # Uncited, a refutation would be applied as readily as a revision.
            before = (f" Call id(s) {', '.join(str(c) for c in stale)} were made before the review "
                      "was raised and show the evidence as it was." if stale else "")
            return (f"supersedes={ctx.supersedes!r} names {cid}, a finding under review: its "
                    "replacement states what a read of its evidence made after the review shows, "
                    f"so cite that read (linked_call_id).{before} When the read shows none of the "
                    "identifiers it names "
                    f"({', '.join(items[:6])}), it shows {cid} wrong: "
                    f"{refuted_exit(cid, 'call <the read>')}.")
        if shows_items(statement, cited, host=host, case_dir=case_dir) is not False:
            return ""
        read = shown[-1].get("call_id")
    except Exception:  # noqa: BLE001 - no graph or trace, nothing to judge
        return ""
    cid = str(node.get("id"))
    return (f"supersedes={ctx.supersedes!r} names {cid}, a finding under review, and none of the "
            f"identifiers it names ({', '.join(items[:6])}) is in the rows of call {read}, which this "
            f"record cites: that read shows {cid} wrong, and a replacement would keep {cid}'s "
            f"indicators and question links. Instead {refuted_exit(cid, f'call {read}')}.")


def _finding_reads(entry: dict, log) -> tuple[list, dict, set] | None:
    """``(ids, read, named)`` of the named finding: the calls the analyst
    cited for it, the hosts each read (tools._gates.citation_support.
    call_read_hosts, the test and the calls of record_finding's cited_hosts
    line: a call Atlas located or auto-filled is not one of them) and the
    case hosts it names, lower case; None when they cannot be read."""
    try:
        from core.forensic_citation import known_case_hosts
        from tools._gates.citation_support import call_read_hosts, claim_terms
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        by = log.index().by_call_id or {}
        added = set(entry.get("located_call_ids") or [])
        ids = [c for c in dict.fromkeys([*(entry.get("input_call_ids") or []), entry.get("linked_call_id")])
               if c not in added and c]
        read = call_read_hosts([by[c] for c in ids if c in by], case_dir)
        named = {h.lower() for h in claim_terms(str(entry.get("description") or ""), known_case_hosts(case_dir),
                                                 host=str(entry.get("host") or ""))["hosts"] if h}
    except Exception:  # noqa: BLE001 - no reads, no correction
        return None
    return ids, read, named


def _host_corrected(host: str, entry: dict, log) -> bool:
    """Whether a record on ``host`` corrects the named finding's host: none
    of the calls the analyst cited for the finding read evidence of a host
    it names, and one read ``host``. The finding was the other host's all
    along, not another finding."""
    got = _finding_reads(entry, log)
    if got is None:
        return False
    seen = {h.lower() for labels in got[1].values() for h in labels}
    return bool(seen) and not (seen & got[2]) and host in seen


def _host_narrowed(ctx, entry: dict) -> bool:
    """Whether the record narrows the named finding to its own host's
    calls: of the calls the analyst cited for the finding, some read a host
    it names and the others only hosts it does not name (the calls the
    cited_hosts line flags as not showing it), and the record cites exactly
    the calls left when the flagged ones are dropped. That is the finding
    corrected, not another one; the host test before kept it on the
    finding's host. Limit: the calls decide, not the words, and a record
    citing one call more or fewer is judged by its words."""
    got = _finding_reads(entry, ctx.log)
    if got is None or not got[2]:
        return False
    ids, read, named = got
    flagged = {c for c, hosts in read.items() if not {h.lower() for h in hosts} & named}
    cited = {int(c) for c in (getattr(ctx, "analyst_call_ids", None) or []) if c}
    return bool(flagged) and len(flagged) < len(read) and cited == set(ids) - flagged


def _claim_of(entry: dict, log) -> dict | None:
    """The claim node the finding ``entry`` minted or was merged into."""
    try:
        from core.claim_graph import load_graph
        case_dir = log.case_dir() if hasattr(log, "case_dir") else None
        nodes = (load_graph(case_dir).get("nodes") or {}) if case_dir else {}
    except Exception:  # noqa: BLE001 - no graph, no claim
        return None
    cid = entry.get("call_id")
    return next((n for n in nodes.values() if isinstance(n, dict) and n.get("kind") == "claim"
                 and cid in {n.get("source_finding_call_id"), *(n.get("merged_finding_call_ids") or [])}), None)


def _same_words(ctx, entry: dict) -> bool:
    """Whether the record is the named finding again by its words: they
    restate, refine or elaborate it, or the guard is off."""
    from tools.misc import _near_duplicate_min, _relation
    return _near_duplicate_min() <= 0 or _relation(
        str(getattr(ctx, "description", "") or ""), str(entry.get("description") or ""),
        elaborates=True, ignore_negation=True) is not None


def _miscited(entry: dict, log) -> bool:
    """Whether the named finding's cited calls do not show it, judged by the
    reader the report check flags findings with, so the finding its remedy
    names is the finding replaced here. No judgement, no exception."""
    try:
        from tools.reasoning import _miscited_finding_entries
        return bool(_miscited_finding_entries([entry], list(getattr(log, "_entries", None) or [])))
    except Exception:  # noqa: BLE001
        return False

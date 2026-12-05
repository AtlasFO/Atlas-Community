"""What a review rules on besides evidence classes, and the one id space
its lines name (tools.reasoning.reason_synthesize under the point contract,
ATLAS_BLOCKER_ITEMS).

A statement is what the analyst told the run before it read anything: an
entry of the prior-knowledge list (ac-NNNN, core.analyst_context) or a
note of the evidence table (en-<digest of label and note>,
core.evidence_links). The review is the one step that sees every claim at
once, so it rules each statement by its id: supported or contradicted by
claims it names, not determined (a suspicion no claim settles), or context
(a statement about the environment no claim bears on). A ruling is stored
on the review's trace entry with the digest of the statement's text and
applies only while that text stands. The state of a statement is its
newest ruling, read through the claims still current: a supported or
contradicted ruling none of whose claims stands any more reads as not
determined.

The claims are listed for the review by code (CLAIMS): every claim id a
review line names (a ruling, a closed point, a gap's bounding pair, a
wording correction) comes from that list, and a finding's trace id shown
beside a claim resolves to that claim.

A span is the time between two consecutive dated claims on one host
(span_rows). The review is listed the spans a ruling is owed on
(review_spans) and rules each by its id: shown on a ground code checks
(a value both bounding claims state, on a span that is not long beside
the case's other spans (long_from); another claim of its host that states
a moment inside it; or one bound declared a reference time), or a gap (a
step no claim states: a review point with the span's window). A shown
line with no such ground is filed as a gap: that the later claim follows
the earlier one is the review's word alone and hides the span. A
ruling is stored on the review's entry by the span's host and claim pair
and stands while its claims, or its point, do and, for a shared value,
while that value is still the pair's own among the host's current claims
and the span is not long among the case's current spans (span_states); a
span with no ruling stays owed, so a step a review passed over is seen by
code."""
from __future__ import annotations

import os
import re
from statistics import geometric_mean
from typing import Any

VERDICTS = ("supported", "contradicted", "not determined", "context")
LINE_CHARS = 240
_TIER_RANK = {"CONFIRMED": 4, "LIKELY": 3, "SUSPECTED": 2, "UNCONFIRMED": 1}   # Atlas's own tier names
_NOTICE = 80                               # room each block keeps for its cut notice


def _fold(text: Any) -> str:
    return " ".join(str(text or "").split())


def statements(case_dir: str | os.PathLike | None) -> list[dict[str, str]]:
    """The standing statements: {id, digest, host, label, text}. An entry of
    the prior-knowledge list keeps its id (a corrected entry is a new one);
    a table note's id is the digest of its label and text, so a re-ordered
    table gives the same ids and an edited note a new one."""
    if not case_dir:
        return []
    from core.investigation_tasks import fingerprint_text
    out: dict[str, dict[str, str]] = {}
    try:
        from core.analyst_context import list_context
        for e in list_context(case_dir, active_only=True):
            text = _fold(e.get("text"))
            if e.get("id") and text:
                out[str(e["id"])] = {"id": str(e["id"]), "digest": fingerprint_text(text)[:12], "host": "",
                                     "label": "", "text": text}
    except Exception:  # noqa: BLE001 - the review runs without the list
        pass
    try:
        from core.evidence_links import case_host_for, load_evidence_links
        for e in load_evidence_links(case_dir).get("entries") or []:
            label, notes = _fold(e.get("label")), _fold(e.get("notes"))
            if not label or not notes:
                continue
            d = fingerprint_text(label + " " + notes)
            named = str(e.get("alias_of") or "") if e.get("kind") == "alias" else (
                "" if e.get("kind") == "principal" else label)
            out["en-" + d[:8]] = {"id": "en-" + d[:8], "digest": d[:12],
                                  "host": case_host_for(case_dir, named) or named, "label": label, "text": notes}
    except Exception:  # noqa: BLE001
        pass
    return list(out.values())


def claim_rows(graph: dict[str, Any], every: bool = False) -> list[dict[str, Any]]:
    """The current claims, oldest first: {id, findings (the trace ids of
    the findings behind it), tier, host, time (the one its statement leads
    with), statement}. ``every``: the replaced and withdrawn claims too."""
    from core.claim_graph import is_current_belief
    from core.incident_window import leading_time
    rows = []
    for n in (graph.get("nodes") or {}).values():
        if not isinstance(n, dict) or n.get("kind", "claim") != "claim" or not n.get("id") \
                or not (every or is_current_belief(n)):
            continue
        st = _fold(n.get("statement"))
        ids = [n.get("source_finding_call_id"), *(n.get("merged_finding_call_ids") or [])]
        rows.append({"id": str(n["id"]), "findings": [int(i) for i in ids if str(i or "").isdigit()],
                     "tier": str(n.get("confidence") or "").upper(), "host": _fold(n.get("host")),
                     "time": leading_time(st), "statement": st})
    return rows


_FINDING_REF_RE = re.compile(r"(?:finding\s*|f-?|#)?(\d+)", re.IGNORECASE)
_MARKED_REF_RE = re.compile(r"(?:finding\s*|f-?|#)\d+", re.IGNORECASE)
_ID_TOKEN_RE = re.compile(r"(?:[a-z]-?|#)?\d+", re.IGNORECASE)      # C0012, F-12, #12, 12
_STRIP = "[]()`*\"' "


def claim_ref(text: str, rows: list[dict[str, Any]], bare: bool = True) -> str:
    """The current claim a review names: its id as CLAIMS lists it, or the
    trace id of a finding behind it (the column beside the id, the id a
    findings text given to the review may carry); "" for any other text.
    ``bare`` False: a plain number is no trace id (only ``[N]``, ``F-N``,
    ``#N``, ``finding N`` are), for a number inside prose."""
    raw = str(text or "").strip().rstrip(".,;:")
    marked = raw.startswith("[") and raw.endswith("]")
    t = raw.strip(_STRIP).rstrip(".,;:")
    if not t:
        return ""
    for r in rows:
        if r["id"].casefold() == t.casefold():
            return r["id"]
    m = _FINDING_REF_RE.fullmatch(t)
    if m and (bare or marked or _MARKED_REF_RE.fullmatch(t)):
        for r in rows:
            if int(m.group(1)) in r["findings"]:
                return r["id"]
    return ""


def claim_refs(text: str, rows: list[dict[str, Any]], every: list[dict[str, Any]] | None = None) -> list[str]:
    """Every current claim a field names, in order, each once. A plain
    number is read as a finding's trace id only in a field that holds ids
    alone (``12, 15``); in a field with words (a rationale: an event id, a
    count, a port) only claim ids and the marked forms name a claim.
    ``every`` (claim_rows(every=True)): a token no current claim answers is
    read against those rows too, so a replaced or withdrawn claim is named;
    a current claim is taken first (a trace id of a re-record's finding)."""
    text = re.sub(r"(?i)\bfindings?\s*#?\s*(?=\d)", "F", str(text or ""))
    toks = [t for t in re.split(r"[,;\s]+|\band\b", text) if t.strip(_STRIP + ".,;:-")]
    bare = all(_ID_TOKEN_RE.fullmatch(t.strip(_STRIP).rstrip(".,;:")) for t in toks)
    found = [claim_ref(tok, rows, bare) or (claim_ref(tok, every, bare) if every else "") for tok in toks]
    return list(dict.fromkeys(c for c in found if c))


def live_claims(graph: dict[str, Any], ids: list[str]) -> list[str]:
    """Each of ``ids`` as it stands now, each once: itself while current; a
    claim folded into its twin, the claim it was folded into while that
    one is current and carries the folded claim's finding (the fold's
    carry, core.claim_graph._carry_twin: the content stands there); none
    for a withdrawn claim or one superseded by a claim that does not carry
    its finding (a refutation, a revision). Every reader of a closing or
    ruling claim reads it through this."""
    from core.claim_graph import is_current_belief
    nodes = (graph or {}).get("nodes") or {}
    out: list[str] = []
    for cid in ids or []:
        cid, seen = str(cid), set()
        n = nodes.get(cid)
        while isinstance(n, dict) and n.get("status") == "superseded" and cid not in seen:
            seen.add(cid)
            nxt = str(n.get("superseded_by") or "")
            m = nodes.get(nxt)
            carried = {str(x) for x in [*((m or {}).get("merged_finding_call_ids") or []),
                                        (m or {}).get("source_finding_call_id")] if x}
            if not isinstance(m, dict) or str(n.get("source_finding_call_id") or "") not in carried:
                n = None
                break
            cid, n = nxt, m
        if isinstance(n, dict) and n.get("kind", "claim") == "claim" and is_current_belief(n):
            out.append(cid)
    return list(dict.fromkeys(out))


def claim_chain(graph: dict[str, Any], cid: str) -> list[dict[str, Any]]:
    """The nodes from ``cid`` along ``superseded_by`` to the chain's end,
    each once: ``cid`` first; [] for an unknown id."""
    nodes = (graph or {}).get("nodes") or {}
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    n = nodes.get(str(cid))
    while isinstance(n, dict) and str(n.get("id")) not in seen:
        seen.add(str(n.get("id")))
        out.append(n)
        if n.get("status") != "superseded":
            break
        n = nodes.get(str(n.get("superseded_by") or ""))
    return out


def claim_now(graph: dict[str, Any], cid: str) -> tuple[str, bool]:
    """What a claim is now: ``(live, same)``, ``live`` the end of its chain
    (claim_chain) while that is a current claim, else "" (withdrawn, or
    replaced by no current claim); ``same`` whether the live claim states
    ``cid``'s words (folded) at its confidence. Whatever path moved it (a
    re-record, a hand supersede, a fold, a refuter), the chain says where
    the claim stands; the one reader of a wording point's state
    (core.work_order.open_point_items)."""
    from core.claim_graph import is_current_belief
    chain = claim_chain(graph, cid)
    end = chain[-1] if chain else None
    if not isinstance(end, dict) or end.get("kind", "claim") != "claim" or not is_current_belief(end):
        return "", False
    first = chain[0]
    same = (_fold(end.get("statement")).casefold() == _fold(first.get("statement")).casefold()
            and str(end.get("confidence") or "").upper() == str(first.get("confidence") or "").upper())
    return str(end.get("id")), same


def claims_block(rows: list[dict[str, Any]], bound: int, first: frozenset | set = frozenset(),
                 pairs: list[tuple[str, str]] | tuple = (), second: list[str] | tuple = ()) -> tuple[str, list[str]]:
    """The CLAIMS list inside ``bound``: one line per claim, cut at
    LINE_CHARS. When the bound holds fewer, the claims in ``first`` (those
    a point, a ruling or a same-object group names) are kept before the
    rest. Only when all of them fit, the claims of ``second`` (those
    COUNT SCOPES sets side by side, core.count_scope) follow in the order
    given, while they fit in half the room ``first`` leaves. The room left
    then is shared in turns: the two claims of the
    next of ``pairs`` (the bounds of the spans the review is to rule, in
    their listing order), a pair only whole, then as many claims of the
    tail (the stronger tier, then the newer) as that pair added. So a
    pair is listed whenever two lines fit, and the claims a ruling, a
    WORDING line or a close rest on keep the same count: a case with
    more spans than room leaves neither with none. The kept ones are
    listed oldest first and the list says how many it left out. Returns
    (text, the ids listed)."""
    if not rows:
        return "", []
    head = ("CLAIMS (the run's current claims; every claim id you write comes from here; "
            "id (finding) [TIER] host time: statement):")

    def line(r: dict) -> str:
        fid = ", ".join(str(i) for i in r["findings"][:2]) or "-"
        return (f"{r['id']} ({fid}) [{r['tier'] or '?'}] {r['host'] or '-'} {r['time'] or '-'}: "
                + r["statement"])[:LINE_CHARS]
    rank = lambda i: (-_TIER_RANK.get(rows[i]["tier"], 0), -i)  # noqa: E731
    index = {r["id"]: i for i, r in enumerate(rows)}
    used, kept = len(head) + _NOTICE, set()

    def take(ids: list[int]) -> bool:
        nonlocal used
        new = [i for i in dict.fromkeys(ids) if i not in kept]
        cost = sum(len(line(rows[i])) + 1 for i in new)
        if used + cost > bound:
            return False
        used += cost
        kept.update(new)
        return True
    if all(take([i]) for i in sorted((i for i in range(len(rows)) if rows[i]["id"] in first), key=rank)):
        half = used + (bound - used) // 2
        for i in [index[c] for c in second if c in index]:
            if i not in kept and (used + len(line(rows[i])) + 1 > half or not take([i])):
                break
        rest = sorted((i for i in range(len(rows)) if i not in kept), key=rank)
        fits = True                        # the tail ends at its first claim the bound has no room for

        def tail(n: int) -> None:
            nonlocal fits
            while fits and n > 0 and rest:
                i = rest.pop(0)
                if i not in kept:
                    fits, n = take([i]), n - 1
        for a, b in pairs:
            had = len(kept)
            if a in index and b in index and take([index[a], index[b]]):
                tail(len(kept) - had)
        tail(len(rows))
    lines = [head] + [line(r) for i, r in enumerate(rows) if i in kept]
    if len(kept) < len(rows):
        lines.append(f"[… {len(rows) - len(kept)} more claims not shown: the input bound …]")
    return "\n".join(lines), [r["id"] for i, r in enumerate(rows) if i in kept]


def ruling_text(r: dict[str, Any] | None) -> str:
    """A standing ruling as the review is shown it."""
    if not r:
        return ""
    by = f" by {', '.join(r['claims'])}" if r.get("claims") and r["verdict"] in VERDICTS[:2] else ""
    stale = f": {', '.join(r['stale'])} no longer stands" if r.get("stale") else ""
    return f"{r['verdict']}{by}{stale}, call {r['call_id']}"


def statements_block(stmts: list[dict[str, str]], standing_rulings: dict[str, dict], bound: int) -> tuple[str, dict]:
    """The STATEMENTS list inside ``bound``: one line per statement with
    its host and, when it has one, its standing ruling; those with no
    ruling first, then the not determined, then the rest; the list says how
    many it left out. Returns (text, {id: digest} of those listed: only a
    statement the review was shown takes its ruling)."""
    if not stmts:
        return "", {}
    head = ("STATEMENTS (what the analyst stated before the run: the analyst's word, not evidence; "
            "id (host): statement [standing ruling]):")

    def rank(s: dict) -> int:
        r = standing_rulings.get(s["id"])
        return 0 if r is None else 1 if r["verdict"] == "not determined" else 2
    lines, shown, used = [head], {}, len(head) + _NOTICE
    ordered = sorted(stmts, key=rank)
    for s in ordered:
        ruling = ruling_text(standing_rulings.get(s["id"]))
        text = (f"{s['label']}: " if s["label"] else "") + s["text"]
        ln = f"{s['id']} ({s['host'] or '-'}): {text[:LINE_CHARS - 40]}" + (f" [{ruling}]" if ruling else "")
        if used + len(ln) + 1 > bound:
            break
        used += len(ln) + 1
        lines.append(ln)
        shown[s["id"]] = s["digest"]
    if len(shown) < len(stmts):
        lines.append(f"[… {len(stmts) - len(shown)} more statements not shown: the input bound …]")
    return ("\n".join(lines) if shown else ""), shown


def duration(seconds: int) -> str:
    d, rest = divmod(max(0, int(seconds)), 86400)
    h, rest = divmod(rest, 3600)
    m, s = divmod(rest, 60)
    if d:
        return f"{d}d{h:02d}h"
    if h:
        return f"{h}h{m:02d}m"
    return f"{m}m" if m else f"{s}s"


SPANS_PER_HOST = 3                         # the spans of one host a review lists


def span_key(s: dict[str, Any]) -> tuple[str, str, str]:
    """A span's identity: its host (case-folded) and its two bounding claims."""
    return (str(s.get("host") or "").casefold(), str(s.get("a") or ""), str(s.get("b") or ""))


def _between(lo: Any, hi: Any) -> int:
    """The seconds between two moments as claims lead with them (0 when
    one cannot be read)."""
    from datetime import datetime
    try:
        return int((datetime.fromisoformat(str(hi)) - datetime.fromisoformat(str(lo))).total_seconds())
    except (TypeError, ValueError):
        return 0


def span_rows(rows: list[dict[str, Any]], name=None) -> dict[str, list[dict[str, Any]]]:
    """Per host the spans between consecutive dated current claims, longest
    first: {host: [{"host", "a", "b", "from", "to", "secs"}, ...]} from
    claim_rows. A claim's host is the name ``name`` gives its host string
    (the forms of one host under one name; the string itself with no
    ``name``), its time the one its statement leads with. Computed, never
    judged. Ceiling: a claim that leads with a reference time (an install
    date, a log's first row) bounds a span like any other; the review rules
    that span shown by that claim."""
    dated: dict[str, list[tuple[str, str]]] = {}
    names: dict[str, str] = {}
    for r in rows:
        host = str((name(r["host"]) if name else r["host"]) or "").strip()
        if host and r["time"]:
            dated.setdefault(names.setdefault(host.casefold(), host), []).append((r["time"], r["id"]))
    out: dict[str, list[dict[str, Any]]] = {}
    for host, moments in dated.items():
        moments.sort()
        spans = []
        for (t1, a), (t2, b) in zip(moments, moments[1:]):
            secs = _between(t1, t2)
            if secs > 0:
                spans.append({"host": host, "a": a, "b": b, "from": t1, "to": t2, "secs": secs})
        if spans:
            out[host] = sorted(spans, key=lambda s: (-s["secs"], s["from"]))
    return out


def long_from(by_host: dict[str, list[dict[str, Any]]]) -> int:
    """The length in seconds from which a span of the case is long (0: none
    is): what a value its two bounds share does not show (span_tie). Taken
    from the case's own spans, every host's and whatever their rulings
    (span_rows; a measure over the unruled ones would move with each
    review): the lower of their lower median, the measure the owed rule
    takes of a host (review_spans), and their geometric mean; a span is
    long when it is at least that and longer than the case's shortest. A
    host is no population: one with two dated claims has one span. The
    median counts spans, so a reference time's span of years moves it by
    one rank; where most spans are long it lies among them, and there the
    geometric mean, which a few spans of a minute pull far below spans of
    hours, is the lower one. No fixed length enters. Ceilings: the measure
    ranks and has no scale: in a case whose spans are all of one scale the
    shorter half is short and the longer half long, whatever that scale
    is; a case's shortest length is never long (one span, or half of them
    at one length: the data cannot tell, and a ruling stored there is read
    again as claims are added, where a filed gap would stay a point); a
    span bounded by a reference time counts like any other."""
    secs = sorted(s["secs"] for spans in by_host.values() for s in spans)
    if not secs:
        return 0
    floor = min(secs[(len(secs) - 1) // 2], geometric_mean(secs))
    return next((x for x in secs if x >= floor and x > secs[0]), 0)


def span_states(log, case_dir: str | os.PathLike | None, graph: dict[str, Any],
                by_host: dict[str, list[dict[str, Any]]], rows: list[dict[str, Any]],
                on_host) -> dict[tuple[str, str, str], dict[str, Any]]:
    """The standing ruling of each span that has one, {span_key: {"verdict",
    "claims", "call_id", "point"}}. "open": a point stands on the span, its
    own gap point (a gap ruling, or a GAP line naming the pair), the open
    point a ``gap | P<id>`` ruling named, or an open gap point on its host
    whose window holds the span (a claim dated inside an open gap, or one
    restating a bound's moment, splits or renames the pair: the parts are
    that point's until it closes, then free). "closed": that point was closed
    (by the claims named, read through live_claims). "shown": the newest
    review that ruled the span ruled it shown on a checked ground
    (rule_spans) and a claim it named is current; a ruling on a value both
    bounds state ("tie") only while span_tie still holds that value over
    the current claim ``rows`` under the host rule ``on_host`` (the rows
    and the rule rule_spans is given) and the measure of ``by_host``
    (long_from): that ground rests on what the host's other dated claims
    state and on the lengths of the case's spans, and a claim recorded
    after the ruling that states the value at another moment, or claims
    that leave the span long among the case's spans, end it, so no span is
    held shown on a value a review of the current claims would file,
    whenever the earlier review ran. Of a closed point and a shown ruling the newer
    review's holds; an open point holds before both. A span with none is
    unruled."""
    from core import work_order as W
    points = {int(i["call_id"]): i for i in log.work_items() if W.is_point(i)}
    open_ids = {i["call_id"] for i in W.open_point_items(log, case_dir)}
    own: dict[tuple[str, str, str], list[int]] = {}
    windows: list[tuple[str, str, str, int]] = []       # (host, from, to, its open gap point)
    for pid, i in points.items():
        ref = i.get("source_ref") or {}
        if ref.get("point") == "gap" and isinstance(ref.get("window"), dict) and ref["window"]:
            k = span_key({"host": ref.get("host"), **ref["window"]})
            own.setdefault(k, []).append(pid)
            if pid in open_ids and ref["window"].get("from") and ref["window"].get("to"):
                windows.append((k[0], str(ref["window"]["from"]), str(ref["window"]["to"]), pid))
    newest: dict[tuple[str, str, str], tuple[dict, Any]] = {}
    for e in reversed(_reviews(log)):
        for r in e.get("span_rulings") or []:
            newest.setdefault(span_key(r), (r, e.get("call_id")))
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    floor = long_from(by_host)
    for spans in by_host.values():
        for s in spans:
            k = span_key(s)
            r, call = newest.get(k, ({}, None))
            named = int(r.get("point") or 0) if r.get("verdict") == "point" else 0
            on = list(own.get(k) or []) + ([named] if named in points else [])
            live = [p for p in on if p in open_ids] or [
                p for h, lo, hi, p in windows if h == k[0] and lo <= s["from"] and s["to"] <= hi]
            if live:
                out[k] = {"verdict": "open", "claims": [], "call_id": call, "point": live[-1]}
                continue
            found: list[tuple[int, dict[str, Any]]] = []
            # A stored shown ruling that names no ground stands on nothing,
            # and one on a value that is no longer the pair's own, or on a
            # span now long among the case's, stands on a tie the current
            # claims do not hold: the span is owed again.
            if r.get("verdict") == "shown" and r.get("ground") and (
                    r["ground"] != "tie" or span_tie("", s, rows, on_host, floor, str(r.get("tie") or ""))):
                claims = live_claims(graph, r.get("claims") or [])
                if claims:
                    found.append((int(call or 0), {"verdict": "shown", "claims": claims, "call_id": call,
                                                   **{f: r[f] for f in ("ground", "tie") if r.get(f)}}))
            for p in on:
                if points[p].get("status") == "resolved":
                    by = live_claims(graph, (points[p].get("source_ref") or {}).get("closed_by") or [])
                    found.append((int(points[p].get("basis_call_id") or 0),
                                  {"verdict": "closed", "claims": by, "call_id": points[p].get("basis_call_id"),
                                   "point": p}))
            if found:
                out[k] = max(found, key=lambda f: f[0])[1]
    return out


def review_spans(by_host: dict[str, list[dict[str, Any]]],
                 states: dict[tuple[str, str, str], dict[str, Any]]) -> dict[str, Any]:
    """Which spans a review is shown: {"list": the spans in listing order,
    "more": how many the per-host bound left out, "unruled": every span a
    ruling is owed on}. Per host a span is owed a ruling when no standing
    ruling covers it and it is at least the lower median of the host's
    spans no ruling covers (an even count: the lower middle), so the
    threshold comes from the data, one stretched span moves it by one
    rank, and once the longer spans are ruled the next ones are owed. A
    host lists its unruled spans longest first, then those with a standing
    shown or closed ruling (``standing``: a later review may rule them
    again), SPANS_PER_HOST in all; a span with an open point is that
    point's and is not listed. Over hosts: the unruled before the standing,
    each host's first before any host's second, the longer first."""
    listing: list[dict[str, Any]] = []
    unruled: list[dict[str, Any]] = []
    more = 0
    for spans in by_host.values():
        free = [s for s in spans if span_key(s) not in states]
        if free:
            floor = sorted(s["secs"] for s in free)[(len(free) - 1) // 2]
            free = [s for s in free if s["secs"] >= floor]
        unruled += free
        stand = [{**s, "standing": states[span_key(s)]} for s in spans
                 if (states.get(span_key(s)) or {}).get("verdict") in ("shown", "closed")]
        rows = free + stand
        more += max(0, len(rows) - SPANS_PER_HOST)
        listing += [{**s, "rank": n} for n, s in enumerate(rows[:SPANS_PER_HOST])]
    listing.sort(key=lambda s: ("standing" in s, s["rank"], -s["secs"], s["host"].casefold()))
    return {"list": listing, "more": more, "unruled": unruled}


def span_line(sid: str, s: dict[str, Any]) -> str:
    """A SPANS line of the review input: the id, the host, the two bounding
    claims with their times, the duration, and a standing ruling with the
    ground it stands on (the value both claims state, a reference time)."""
    st = s.get("standing") or {}
    by = (f" by {', '.join(st['claims'])}" if st.get("claims") else f" with P{st['point']}" if st.get("point") else "")
    by += (f" (both name {st['tie']})" if st.get("tie") else " (a reference time)" if st.get("ground") == "reference"
           else "")
    return (f"{sid} | {s['host']} | {s['a']} {s['from']} .. {s['b']} {s['to']} | {duration(s['secs'])}"
            + (f" [{st['verdict']}{by}, call {st['call_id']}]" if st else ""))


# A span ruling line, wherever it stands in the reply: ``S<n> | shown |
# <claim ids> | <a value both claims state>``, ``S<n> | reference | <claim
# id>`` or ``S<n> | gap | <the step no claim states, or P<id>>``.
# The verdict is the first ``|`` field after the S-id that leads with
# shown, reference or gap as a whole word (a reply that copies the input line's
# fields, host, bounds and duration, before its verdict rules the span
# all the same; a host named gap-01 is no verdict); what follows it is
# the third field (with a shown line's fourth, its value, behind a ``|``).
# SPAN_REF_RE: any line that leads with an S-id and a separator (a ruling
# in or out of form): never a blocker line (tools.reasoning.review_points).
SPAN_REF_RE = re.compile(r"^\s*(?:[-*\u2022]|\d+[.)])?[\s`*]*S\d+[`*]*\s*[|:]", re.IGNORECASE)
_SPAN_RE = re.compile(r"^S(\d+)\s*[|:]\s*(.*)$", re.IGNORECASE)
_SPAN_VERDICT_RE = re.compile(r"^(shown|gap|reference)(?![\w.-])\s*(?:by\b)?\s*[|:]?\s*(.*)$", re.IGNORECASE)
_NO_SUBJECT_RE = re.compile(r"^(?:[-.\u2026\s]*|<[^<>]*>|none|n/?a)$", re.IGNORECASE)


def no_subject(text: Any) -> bool:
    """Whether a line's subject field names nothing: empty, dashes or
    dots, a whole ``<...>`` placeholder copied from a form, "none", "n/a"."""
    return _NO_SUBJECT_RE.match(_fold(text)) is not None


def parse_spans(conclusion: str) -> list[dict[str, str]]:
    """The span ruling lines of a review, anywhere in the reply (bullet,
    bold and backticks optional; ``:`` may stand for the first ``|``; the
    input line's own fields may stand before the verdict): each
    {"id": "S<n>", "verdict": shown | reference | gap, "text": the fields
    after the verdict}."""
    out: list[dict[str, str]] = []
    for raw in str(conclusion or "").splitlines():
        s = re.sub(r"[`*]", "", re.sub(r"^\s*(?:[-*\u2022]|\d+[.)])\s*", "", raw)).strip()
        m = _SPAN_RE.match(s)
        fields = m.group(2).split("|") if m else []
        for n in range(len(fields)):
            v = _SPAN_VERDICT_RE.match("|".join(fields[n:]).strip())
            if v:
                out.append({"id": f"S{int(m.group(1))}", "verdict": v.group(1).casefold(), "text": v.group(2).strip()})
                break
    return out


def moment_inside(statement: str, lo: Any, hi: Any) -> bool:
    """Whether a statement states a moment strictly between two moments: a
    moment equal to a bound restates that bound and says nothing of the
    time between them. The one test of a gap's close by a claim
    (tools.reasoning._in_gap) and of a span shown by a claim (rule_spans)."""
    from core.incident_window import stated_times
    return any(str(lo) < t < str(hi) for t in stated_times(statement))


# A date or a clock time inside a value: the two moments are what a span
# lies between, so a value holding one ties nothing.
_MOMENT_RE = re.compile(r"\d{4}-\d{2}-\d{2}|\b\d{1,2}:\d{2}\b")
_VALUE_EDGE = " .,;:()[]{}<>\"'"
# What a shown ruling is filed as when it names no ground code can check:
# the point's text, which the report prints. It states the stored state
# and nothing code did not check.
NO_GROUND = "what happened between the two claims is not established"


def _states(statement: str, value: str) -> bool:
    """Whether a statement holds a value as written, whole (case-folded):
    sync1 is not in sync10, tool.exe is in a path that ends with it."""
    return re.search(r"(?<![\w.-])" + re.escape(value.casefold()) + r"(?![\w-]|\.\w)", statement.casefold()) is not None


def _name(word: str) -> bool:
    """Whether a word is written as a name (a lexical shape, no list of
    names): it holds a mark or a digit beside a letter (first.last,
    svc-name, file.exe, task7, 0x1f) or a capital behind its first
    letter without being all capitals (MixedCaseName). A plain word
    (session, Security, Administrator), an acronym (RDP) and a number (an
    event id, a count, a port, a process id) stand in the statements of
    unrelated events. Ceiling: an account or a tool written as a plain
    word names no tie, and a hyphenated plain compound counts as a name."""
    return any(c.isalnum() for c in word) and not word.isdigit() and (
        not word.isalpha() or (word[1:] != word[1:].lower() and word != word.upper()))


def tie_value(text: str, earlier: str, later: str, barred) -> str:
    """The value a shown ruling names that both bounding statements hold
    ("" for none): what ties the later event to the earlier one in the
    claims' own words. Read from the ruling's fields as the review may
    write it: a whole field behind the claim ids or a quoted string (a
    path also by its last segment, the file: one claim may state the
    folder and the name apart), or a word written as a name (_name; a
    word with a path separator may be the head of a path cut at a space
    and is not read). A value ties only when one of its words is written
    as a name: a number, a plain word and a phrase of plain words tie
    nothing, as a whole field or quoted too. A phrase inside a field is
    not read. Never a value ``barred(value)`` names (the caller's rule:
    span_tie's) and never one holding a date or a time. Ceiling: which
    value ties two events is the review's choice; code checks that both
    claims state it and that it is no barred one."""
    text = str(text or "")
    whole = text.split("|")[1:] + [m.group(1) or m.group(2) for m in re.finditer(r"'([^']+)'|\"([^\"]+)\"", text)]
    whole += [re.split(r"[\\/]", w.strip(_VALUE_EDGE))[-1] for w in whole if re.search(r"[\\/]", w)]
    marked = [w for w in (t.strip(_VALUE_EDGE) for t in text.replace("|", " ").split())
              if _name(w) and not re.search(r"[\\/]", w)]
    return next((v for v in dict.fromkeys(x.strip(_VALUE_EDGE) for x in [*whole, *marked])
                 if _ties(v, earlier, later, barred)), "")


def _ties(value: str, earlier: str, later: str, barred) -> bool:
    """tie_value's test of one value, also the test a stored tie is read
    again by (span_tie): it names something, holds no moment, has a word
    written as a name, is not barred, and both statements state it."""
    return bool(len(value) >= 2 and not no_subject(value) and not _MOMENT_RE.search(value)
                and any(_name(w.strip(_VALUE_EDGE)) for w in value.split()) and not barred(value)
                and _states(earlier, value) and _states(later, value))


def span_tie(text: str, span: dict[str, Any], rows: list[dict[str, Any]], on_host, floor: int,
             stored: str | None = None) -> str:
    """tie_value for one listed span over the current claim rows ("" when
    a bound is no current claim): the value has to be the pair's own on
    the span's host, and the span not long among the case's spans
    (``floor``, long_from of the case's spans: 0 for no long span). A value
    two events share says nothing of the time between them: it shows two
    consecutive steps, and on a long span the two claims are the account's
    logon and what it did hours later, so a long span is shown by a claim
    inside it or a reference time (rule_spans) and by no value. With ``stored`` (a stored ruling's value, span_states)
    that value alone is tested, by the same rule, and ``text`` is not
    read: "" once it no longer ties the pair. Barred are the host in any form (``on_host``, the
    caller's host rule: every claim of the span names it) and, on the
    same ground, a value that another dated claim of that host (a bound
    of another of its spans) states at another moment than the two
    bounds': the account that acts throughout, the tool every step uses.
    Such a value says the two events are parts of one story, not that the
    later one follows from the earlier one with nothing between. Ceilings:
    a value only the two bounds name ties a span the measure leaves short
    whatever lies between (long_from's ceilings); an object that three
    dated claims of a host name ties none of their spans."""
    by = {r["id"]: r for r in rows}
    a, b = by.get(span.get("a")), by.get(span.get("b"))
    if not a or not b:
        return ""
    host, moments = span.get("host"), (span.get("from"), span.get("to"))
    if floor and (span.get("secs") or _between(*moments)) >= floor:
        return ""

    def barred(value: str) -> bool:
        return on_host({"host": value, "statement": ""}, host) or any(
            r is not a and r is not b and r.get("time") and r["time"] not in moments
            and on_host({**r, "statement": ""}, host) and _states(r["statement"], value) for r in rows)
    if stored is not None:
        return stored if _ties(stored, a["statement"], b["statement"], barred) else ""
    return tie_value(text, a["statement"], b["statement"], barred)


def rule_spans(conclusion: str, shown: dict[str, dict[str, Any]], rows: list[dict[str, Any]], on_host,
               floor: int, points: set[int] | frozenset = frozenset()) -> list[dict[str, Any]]:
    """A review's span rulings as they are stored: one per span it was
    shown (``shown`` {S-id: {"host", "a", "b", "from", "to"} and, for a
    span listed with a standing ruling, "standing": a shown ruling's
    claims and ground, or "closed" for a closed point}; an id it was not
    shown makes nothing, the last ruling of an id wins), each the span's
    fields and its "verdict".

    "shown" only on a ground code checks, named in "ground": "claim", a
    current claim the line names that is not a bound, is on the span's
    host (``on_host(claim row, host)``, the caller's host rule) and states
    a moment inside the span (moment_inside: what closes a gap on that
    span shows it); "tie", a value the line names that both bounding
    claims state and no other dated claim of the host does, on a span
    shorter than ``floor`` (the caller's long_from of the case's spans;
    span_tie, kept as "tie"); "reference", a ``reference`` line that names the
    bound it declares a reference time ("claims": the bounds it names;
    one that names neither is no ruling). A shown line with none of these
    keeps a standing shown ruling, rules nothing on a span whose point
    was closed (the close stands; a gap filed there would raise the
    settled point again), and on any other span is stored as a "gap"
    with NO_GROUND as its text and "filed": the review's word that the
    later claim follows the earlier one is no ground, whatever the span's
    length, and a span so ruled would be hidden from the report. A value
    the two claims share is a ground on the case's shorter spans only:
    short consecutive steps stay shown by the value their two claims
    alone share, and the same line on a long span is filed.

    "point" with the id of the open point the line names as the step
    (``gap | P<id>``, only a point of ``points``, those the review was
    shown); "gap" with the step as written ("text"). A line whose field
    names nothing (empty, a placeholder) is no ruling: the span stays
    unruled and is listed again."""
    by_id = {k.casefold(): k for k in shown or {}}
    by_claim = {r["id"]: r for r in rows}
    out: dict[str, dict[str, Any]] = {}
    for p in parse_spans(conclusion):
        sid = by_id.get(p["id"].casefold())
        if not sid or no_subject(p["text"]):
            continue
        span = shown[sid]
        row: dict[str, Any] = {"id": sid, **{k: span.get(k) for k in ("host", "a", "b", "from", "to")}}
        bounds = (row["a"], row["b"])
        named = re.match(r"P(\d+)\b", p["text"], re.IGNORECASE)
        ids, _sep, rest = p["text"].partition("|")
        if p["verdict"] == "reference" or (p["verdict"] == "shown"
                                           and re.fullmatch(r"reference(?: time)?", rest.strip(_VALUE_EDGE),
                                                        re.IGNORECASE)):
            said = [c for c in claim_refs(ids, rows) if c in bounds]
            if said:
                out[sid] = {**row, "verdict": "shown", "claims": said, "ground": "reference"}
        elif p["verdict"] == "shown":
            inner = [c for c in claim_refs(ids, rows) if c not in bounds and c in by_claim
                     and on_host(by_claim[c], row["host"])
                     and moment_inside(by_claim[c]["statement"], row["from"], row["to"])]
            tie = "" if inner else span_tie(p["text"], row, rows, on_host, floor)
            standing = span.get("standing") or {}
            if inner:
                out[sid] = {**row, "verdict": "shown", "claims": inner, "ground": "claim"}
            elif tie:
                out[sid] = {**row, "verdict": "shown", "claims": list(bounds), "ground": "tie", "tie": tie}
            elif standing.get("claims") and standing.get("ground"):
                out[sid] = {**row, "verdict": "shown",
                            **{k: standing[k] for k in ("claims", "ground", "tie") if standing.get(k)}}
            elif standing:
                continue
            else:
                out[sid] = {**row, "verdict": "gap", "text": NO_GROUND, "filed": True}
        elif named:
            if int(named.group(1)) in points:
                out[sid] = {**row, "verdict": "point", "point": int(named.group(1))}
        else:
            out[sid] = {**row, "verdict": "gap", "text": _fold(p["text"])}
    return list(out.values())


_HEAD_RE = re.compile(r"(?im)^[ \t>#*-]*STATEMENTS\**(?:\s*\([^)]*\))?\s*\**:")
# The section ends at the next header in the contract's all-caps form
# (BLOCKERS:, FINDINGS:); a prose line such as "Reason: ..." does not end it.
_OTHER_HEAD_RE = re.compile(r"^[ \t>#*-]*\**[A-Z][A-Z _-]{2,}\**(?:\s*\([^)]*\))?\s*\**:")
# A ruling line: the statement id, then ``|`` (after the id or the
# ``(host)`` the input lists beside it) or ``:`` right after the id. The
# input's own line, ``id (host): text``, is no ruling.
_RULING_RE = re.compile(r"^(ac-\d+|en-[0-9a-f]{8})\b(?:(?:\s*\([^)]*\))?\s*\||\s*:)\s*(.*)$", re.IGNORECASE)
_VERDICT_RE = re.compile(r"^(not[ _]determined|undetermined|supported|contradicted|context)\b\s*(.*)$",
                         re.IGNORECASE)
_VERDICT_FORMS = {"supported": "supported", "contradicted": "contradicted", "context": "context",
                  "not determined": "not determined", "not_determined": "not determined",
                  "undetermined": "not determined"}


def parse_rulings(conclusion: str) -> list[dict[str, str]]:
    """The ruling lines of a review: under its last STATEMENTS: header, one
    ``<id> | <verdict> | <claim ids or ->`` per line (bullet optional; the
    id may carry the ``(host)`` the input shows, ``:`` may follow a bare
    id; the verdict field may go on, ``supported by C0012``, and that rest
    is its claims when the third field is empty), to the next all-caps
    header. Each {"id", "verdict", "claims" (the field as written)}; a line
    in another form or with another verdict word is none."""
    text = str(conclusion or "")
    heads = list(_HEAD_RE.finditer(text))
    if not heads:
        return []
    out: list[dict[str, str]] = []
    for raw in text[heads[-1].end():].splitlines():
        s = re.sub(r"[`*]", "", re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", raw)).strip()
        m = _RULING_RE.match(s)
        if not m:
            if _OTHER_HEAD_RE.match(raw.strip()):
                break
            continue
        fields = [f.strip() for f in m.group(2).split("|")]
        v = _VERDICT_RE.match(fields[0])
        if not v:
            continue
        claims = fields[1] if len(fields) > 1 else ""
        if not claims.strip("- ") and v.group(2):
            claims = v.group(2)
        out.append({"id": m.group(1), "verdict": _VERDICT_FORMS[" ".join(v.group(1).casefold().split())],
                    "claims": claims})
    return out


def rule(conclusion: str, shown: dict[str, str], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A review's rulings as they are stored: one per statement it was
    shown (``shown`` {id: digest}; an id it was not shown is dropped, the
    last line of an id wins), with the claims its line names that are
    current. A supported or contradicted line naming no current claim is
    stored as not determined (``unnamed``): a verdict with no claim behind
    it is none."""
    by_id = {k.casefold(): k for k in shown}
    out: dict[str, dict[str, Any]] = {}
    for r in parse_rulings(conclusion):
        sid = by_id.get(r["id"].casefold())
        if not sid:
            continue
        claims = claim_refs(r["claims"], rows) if r["verdict"] in VERDICTS[:2] else []
        row: dict[str, Any] = {"id": sid, "digest": shown[sid], "verdict": r["verdict"], "claims": claims}
        if r["verdict"] in VERDICTS[:2] and not claims:
            row.update(verdict="not determined", unnamed=r["verdict"])
        out[sid] = row
    return list(out.values())


def _reviews(log) -> list[dict[str, Any]]:
    with log._lock:
        return [e for e in log._entries or [] if e.get("type") == "reason_call"
                and e.get("tool") == "reason_synthesize" and e.get("success")]


def reviewed(log) -> bool:
    """Whether a review stored rulings in this trace (the report then
    says of a statement with none that no review ruled it)."""
    return any(isinstance(e.get("statement_rulings"), list) for e in _reviews(log))


def standing(log, case_dir: str | os.PathLike | None, stmts: list[dict[str, str]] | None = None,
             graph: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """{statement id: {"verdict", "claims", "call_id", "stale"}} for each
    standing statement a review ruled: its newest ruling whose digest is
    the statement's text now (a review that leaves a statement out changes
    nothing). A supported or contradicted ruling is read through the
    current claims (live_claims: a claim folded into its twin reads as the
    twin): with none of its claims current it is not determined,
    ``stale`` naming the claims that left."""
    if log is None or not case_dir:
        return {}
    stmts = statements(case_dir) if stmts is None else stmts
    want = {s["id"]: s["digest"] for s in stmts}
    if not want:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for e in reversed(_reviews(log)):
        for r in e.get("statement_rulings") or []:
            sid = str(r.get("id") or "")
            if sid in want and sid not in out and r.get("digest") == want[sid]:
                out[sid] = {"verdict": str(r.get("verdict")), "claims": list(r.get("claims") or []),
                            "call_id": e.get("call_id"), "stale": []}
    if any(r["claims"] for r in out.values()):
        if graph is None:
            from core.claim_graph import load_graph
            graph = load_graph(case_dir)
        for r in out.values():
            live = live_claims(graph, r["claims"])
            if r["claims"] and not live:
                r.update(verdict="not determined", stale=r["claims"], claims=[])
            else:
                r["claims"] = live
    return out


def unruled(log, case_dir: str | os.PathLike | None) -> list[str]:
    """The standing statements a review still owes a ruling: none stored
    for the text as it stands, or one whose claims all left."""
    stmts = statements(case_dir)
    if not stmts:
        return []
    got = standing(log, case_dir, stmts)
    return [s["id"] for s in stmts if s["id"] not in got or got[s["id"]]["stale"]]

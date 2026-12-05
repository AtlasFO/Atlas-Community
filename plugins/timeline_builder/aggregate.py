"""Fold kept timeline rows of one kind into summary rows.

Example: 2000 logons of one account on one host and day become a handful
of summaries in time order, each naming the claim values its rows hold
and their addresses and users with their counts. The rows themselves stay
in ``.timeline_build/``; only the curated export shrinks.

Two folds. The general one groups rows that agree in type, source, host,
day and the claim values they hold; a group of ``min_group_size`` or more
becomes up to ``max_summaries_per_storm`` summaries. The routine one takes
rows the curation calls routine (a group its host already showed before
the incident began, or one with many rows in a log that begins later) and
gives one row per (type, table, host, basis) whatever the count, with the
counts per day. No address is part of a key: a host scanned from
thousands of addresses gives a few rows that list them.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from typing import Callable, Iterable

from plugins.timeline_builder.collapse import CHAIN_SUMMARY_TITLE, _source_family, _src_ip, _stable_source_id
from plugins.timeline_builder.models import NormalizedTimelineEvent
from plugins.timeline_builder.taxonomy import VOLUME_EVENT_TYPES

# What a summary row's title starts with: how a reader of the exported
# timeline tells a summary from an event's own row (is_summary_title).
SUMMARY_TITLE = "Summary: "
ROUTINE_TITLE = "Routine: "
# How many names a summary lists of one kind before it counts the rest.
_LISTED = 40


def is_summary_title(title: str) -> bool:
    """Whether a timeline row's Event cell is a summary's (this module's
    two folds, the chain collapse): such a row states a count of events,
    not an event."""
    t = str(title or "")
    return t.startswith((SUMMARY_TITLE, ROUTINE_TITLE)) or CHAIN_SUMMARY_TITLE in t


def _parse_ts(ts: str) -> datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    # Normalize trailing Z
    cand = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(cand)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.strptime(raw[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _bucket_key(ts: str, bucket_seconds: int) -> str:
    dt = _parse_ts(ts)
    if dt is None:
        return ts or ""
    epoch = int(dt.timestamp())
    b = epoch - (epoch % max(1, bucket_seconds))
    return datetime.fromtimestamp(b, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def is_summary(ev: NormalizedTimelineEvent) -> bool:
    """A row that already stands for several events: a chain summary or a
    fold's summary. Never folded again."""
    return (ev.event_type or "") == "event_chain_summary" or bool((ev.facts or {}).get("aggregated")) \
        or is_summary_title(ev.title)


def _stays_whole(ev: NormalizedTimelineEvent) -> bool:
    facts = ev.facts or {}
    return bool(facts.get("claim_id") or facts.get("pinned")) or (ev.event_type or "") == "investigation_finding" \
        or (ev.title or "").lower().startswith("finding ") or is_summary(ev)


def fold_key(ev: NormalizedTimelineEvent, bucket_seconds: int = 86400,
             held: frozenset[str] = frozenset()) -> tuple | None:
    """The general fold's group of an event, None for a row that stays
    whole (a narrative anchor, a row a call returned, a summary): its
    type, its source without the row's own number, the source's family and
    channel (an event id alone names different events in two channels),
    its host, its UTC bucket (a day by default) and the claim values it
    holds, so a claimed account's rows fold among themselves and a row
    that also holds a claimed address stays apart from them."""
    if _stays_whole(ev):
        return None
    return ("fold", ev.event_type or "", _stable_source_id(ev), _source_family(ev),
            str((ev.facts or {}).get("channel") or "").lower(), (ev.host or "").lower(),
            _bucket_key(ev.timestamp, bucket_seconds), held)


def routine_key(ev: NormalizedTimelineEvent, basis: str = "before") -> tuple:
    """The routine fold's group: one per (type, table, host) and basis on
    which the curation calls the rows routine ("before": their kind shows
    before the incident began; "count": the count rule of a log that
    begins later). The basis is the key's last part: the row states it."""
    return ("routine", ev.event_type or "", str((ev.facts or {}).get("table") or ""), (ev.host or "").lower(),
            basis)


def _outside(address: str) -> bool:
    from core.ioc_pivots import _indicator_weight
    return _indicator_weight("ip", address) >= 3


@lru_cache(maxsize=65536)
def _cell_addresses(cell: str) -> frozenset[str]:
    """The addresses one cell names, IPv4 and IPv6 in their canonical
    form, read by the shared extractor (a version number inside a path is
    none). A cell with fewer than three dots and two colons holds none."""
    if cell.count(".") < 3 and cell.count(":") < 2:
        return frozenset()
    from core.entities import extract
    return frozenset(e[3:] for e in extract(cell) if e.startswith("ip:"))


@lru_cache(maxsize=4096)
def _account_column(name: str) -> bool:
    from core.table_rows import is_account_column
    return is_account_column(name)


def _addresses(ev: NormalizedTimelineEvent) -> set[str]:
    """The addresses an event's own cells name, else the one its text names."""
    facts = ev.facts or {}
    fields = facts.get("fields")
    if isinstance(fields, dict) and fields:
        return {a for v in fields.values() for a in _cell_addresses(str(v))}
    one = str(facts.get("src_ip") or facts.get("ip") or "") or _src_ip(ev)
    return {one} if one else set()


def _counted(counts: Counter, first: Callable[[str], bool] | None = None) -> str:
    """``name (n), ...`` most frequent first (those ``first`` picks before
    the others), _LISTED of them, then how many more."""
    names = sorted(counts, key=lambda k: (not first(k) if first else False, -counts[k], k))
    text = ", ".join(f"{k} ({counts[k]})" for k in names[:_LISTED])
    return text + (f", +{len(names) - _LISTED} more" if len(names) > _LISTED else "")


def _listed(names: list[str]) -> str:
    return ", ".join(names[:_LISTED]) + (f", +{len(names) - _LISTED} more" if len(names) > _LISTED else "")


def _differing(part: list[NormalizedTimelineEvent], users_listed: bool) -> str:
    """What tells the members of a summary apart, for a type where each
    row is an act of its own (a service installed, a task created): the
    distinct values of the first of their fields that differs, in the
    fields' own order, else their distinct titles. "" when nothing does.
    A field the summary lists already is passed over (an account column
    when it lists users, a field whose every value holds an address): the
    acts differ in what was installed or created, not in who is listed."""
    names: dict[str, None] = {}
    for e in part:
        fields = (e.facts or {}).get("fields")
        for name in fields if isinstance(fields, dict) else ():
            names.setdefault(str(name))
    for name in names:
        values = list(dict.fromkeys(str(((e.facts or {}).get("fields") or {}).get(name) or "") for e in part))
        values = [v for v in values if v]
        if len(values) > 1 and not (users_listed and _account_column(name)) \
                and not all(_cell_addresses(v) for v in values):
            return f" {name}: {_listed(values)}."
    titles = list(dict.fromkeys(e.title for e in part if e.title))
    return f" Titles: {_listed(titles)}." if len(titles) > 1 else ""


def _routine_basis(basis: str, min_group: int) -> str:
    """What a routine row says of its rows' kinds, by the basis the
    curation called them routine on: a row must not state a record before
    the incident that the count rule never saw."""
    if basis == "count":
        return (f"of kinds with {min_group} or more rows in a log that begins after the incident began on this "
                f"host")
    return "of kinds this host's records show before the incident began"


def _summary(part: list[NormalizedTimelineEvent], weight: Callable[[NormalizedTimelineEvent], int],
             routine: str = "", min_group: int = 0, held: Iterable[str] = ()) -> NormalizedTimelineEvent:
    """One summary row of ``part`` (time order). ``routine``: the basis of
    a routine row, "" for a general summary; ``held``: the claim values
    every member holds (the fold key's), named in the text so the folded
    rows of a claimed file or address still say which. A summary whose
    members share one title is titled by it (an event id no map names has
    only its type's "windows event" otherwise). It carries no member's
    line, record reference or fields: a reference a finding cites must
    never resolve to a row that stands for other records too. Sample
    references stay in its text."""
    first, last = part[0], part[-1]
    et = first.event_type or "event"
    total = sum(weight(e) for e in part)
    addresses: Counter = Counter()
    users: Counter = Counter()
    days: Counter = Counter()
    groups: Counter = Counter()
    titles: dict[str, set[str]] = defaultdict(set)
    for e in part:
        w = weight(e)
        for a in _addresses(e):
            addresses[a] += w
        user = (e.user or "").strip()
        if user and not user.endswith("$"):
            users[user] += w
        days[(e.timestamp or "")[:10]] += w
        group = str((e.facts or {}).get("group") or "").strip("|") or "-"
        groups[group] += w
        titles[group].add((e.title or "").strip())
    shared = {t for of_group in titles.values() for t in of_group}
    what = next(iter(shared)) if len(shared) == 1 and "" not in shared else et.replace("_", " ")
    if routine:
        per_day = _listed([f"{d} ({days[d]})" for d in sorted(days)])
        # (A kind is named by its group and, when its rows share one, their title.)
        kinds = Counter({(f"{g} {next(iter(titles[g]))}" if len(titles[g]) == 1 and "" not in titles[g] else g): n
                         for g, n in groups.items()})
        desc = (f"{total} {et} events on {first.host or 'unknown host'} from {first.timestamp} to {last.timestamp}, "
                f"{_routine_basis(routine, min_group)}. Per day: {per_day}. Kinds: {_counted(kinds)}.")
    else:
        desc = f"Aggregated {total} {et} events from {first.timestamp} to {last.timestamp}."
        labels = sorted(held)
        if labels:
            desc += f" Claim values: {_listed(labels)}."
    if addresses:
        desc += f" Addresses: {_counted(addresses, _outside)}."
    if users:
        desc += f" Users: {_counted(users)}."
    if et not in VOLUME_EVENT_TYPES:
        desc += _differing(part, bool(users))
    refs = [e.record_ref for e in part[:3] if e.record_ref]
    if refs:
        desc += f" Sample refs: {'; '.join(refs)}."
    facts = {"aggregated": True, "aggregated_count": total, "aggregated_users": sorted(users)[:100],
             **({"routine": routine} if routine else {})}
    return NormalizedTimelineEvent(
        timestamp=first.timestamp, host=first.host, user=next(iter(users)) if len(users) == 1 else "",
        event_type=et, title=f"{ROUTINE_TITLE if routine else SUMMARY_TITLE}{total}× {what}",
        description=desc, source_artifact=first.source_artifact, source_identifier=_stable_source_id(first),
        original_tool="timeline_aggregate", facts=facts)


def aggregate_storms(
    events: Iterable[NormalizedTimelineEvent],
    *,
    min_group_size: int = 8,
    bucket_seconds: int = 86400,
    max_summaries_per_storm: int = 5,
    key: Callable[[NormalizedTimelineEvent], tuple | None] | None = None,
    weight: Callable[[NormalizedTimelineEvent], int] | None = None,
    folded: set[int] | None = None,
) -> tuple[list[NormalizedTimelineEvent], dict]:
    """Fold the groups ``key`` makes into summary rows.

    ``key`` gives an event's group or None for a row that stays whole;
    by default fold_key with no claim values. A general group smaller than
    ``min_group_size`` passes through unchanged; a larger one becomes
    ``min(max_summaries_per_storm, n // min_group_size)`` summaries of
    near-equal size in time order, so no part is ever too small to be a
    summary and no row is left loose beside them. A routine group (its key
    starts with "routine") of two or more becomes one summary. ``weight``:
    how many events a row stands for (1; the last kept row of a collapsed
    chain also stands for the rows the collapse left out). ``folded``,
    when given, receives the id() of every row a summary replaced.
    """
    ordered = list(events)
    key = key or (lambda ev: fold_key(ev, bucket_seconds))
    weight = weight or (lambda _ev: 1)
    groups: dict[tuple, list[NormalizedTimelineEvent]] = defaultdict(list)
    out: list[NormalizedTimelineEvent] = []
    for ev in ordered:
        k = key(ev)
        if k is None:
            out.append(ev)
        else:
            groups[k].append(ev)

    storms = collapsed = 0
    folded = folded if folded is not None else set()
    for k, members in groups.items():
        # A routine key ends in its basis, a general key (fold_key) in the
        # claim values its rows hold.
        routine = str(k[-1]) if k[0] == "routine" else ""
        held = k[-1] if k[0] == "fold" else ()
        n = len(members)
        if n < (2 if routine else min_group_size):
            out.extend(members)
            continue
        storms += 1
        members.sort(key=lambda e: (e.timestamp or "", e.user or ""))
        parts = 1 if routine else max(1, min(max_summaries_per_storm, n // max(1, min_group_size)))
        size, extra = divmod(n, parts)
        at = 0
        for i in range(parts):
            part = members[at:at + size + (1 if i < extra else 0)]
            at += len(part)
            out.append(_summary(part, weight, routine, min_group_size, held))
            collapsed += len(part) - 1
        folded.update(id(e) for e in members)

    out.sort(key=lambda e: (e.timestamp or "", e.host or "", e.event_type or ""))
    stats = {
        "input_events": len(ordered),
        "output_events": len(out),
        "storms_aggregated": storms,
        "events_collapsed": collapsed,
        "min_group_size": min_group_size,
        "bucket_seconds": bucket_seconds,
    }
    return out, stats

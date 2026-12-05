"""Curate master timeline to investigation-relevant events only.

``reports/master_timeline.tsv`` is a **curated** deliverable, not a raw dump.
The store under ``.timeline_build/`` holds thousands of events; finalize
collapses repetitive chains, then this module:

  1. Takes the hosts and the typed values the case's current claims name
  2. Scores each event: a claim value in its own cells, its place in the
     incident window of its host, the evidence class the narrative asserts
  3. Promotes samples of an asserted class nothing else kept
  4. Folds what was kept (aggregate): rows that agree in kind, host, day
     and claim values into summaries, and a host's routine volume inside
     the window into one row per type, table and basis

Everything else stays in the raw builder store for search — it does not ship
in ``master_timeline.tsv``.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from plugins.timeline_builder.aggregate import aggregate_storms, fold_key, is_summary, routine_key
from plugins.timeline_builder.collapse import CHAIN_SUMMARY_TITLE, chain_key
from plugins.timeline_builder.models import NormalizedTimelineEvent
from plugins.timeline_builder.taxonomy import (
    CORROBORATIVE_EVENT_TYPES,
    VOLUME_EVENT_TYPES,
    EvidenceClass,
    classes_from_narrative,
    classify_event,
    narrative_texts_from_case,
)

# The shapes of two identifiers the shared entity extractor has no kind
# for: a MAC address (six pairs under one separator: a time range written
# "12:14:23-12:16:00" is none) and a device serial (8 to 16 hex characters
# with a digit and a letter). Read from a claim's statement only: a
# locator's GUIDs and offsets have the same shapes.
_MAC_RE = re.compile(r"\b[0-9a-fA-F]{2}([:\-])(?:[0-9a-fA-F]{2}\1){4}[0-9a-fA-F]{2}\b")
_SERIAL_RE = re.compile(r"\b(?=[A-Fa-f0-9]*\d)(?=[A-Fa-f0-9]*[A-Fa-f])[A-Fa-f0-9]{8,16}\b")

# The kinds the shared extractor finds in a cell, by the family whose key
# two spellings of one value share (the kinds of core.entities and of a
# claim's indicator rows). Any other kind (a path, a registry key, a
# service, a task, a MAC, a serial, a pattern) is asked of a cell by the
# record gate's presence rule (core.indicators._found).
_FAMILY = {"account": "account", "user": "account", "file": "file", "md5": "hash", "sha1": "hash",
           "sha256": "hash", "hash": "hash", "url": "url", "ip": "ip", "domain": "domain", "email": "email"}
_FOUND_KIND = {"user": "account", "md5": "hash", "sha1": "hash", "sha256": "hash"}


def _key(kind: str, value: str) -> tuple[str, str] | None:
    """``(family, key)`` of a typed value, the same for a claim's value and
    for an entity read from a cell: an account and a file by their last
    segment (core.ioc_pivots._ioc_key), a URL without what cannot end one,
    an address in its canonical form, the others lower-cased. None for a
    kind no extractor finds.

    Known limit: an account's key drops its domain, so CORP\\administrator
    meets WS01\\administrator. A local and a domain account of one name
    are told apart only by the host of the row."""
    family = _FAMILY.get(kind)
    v = str(value or "").strip()
    if family is None or not v:
        return None
    if family in ("account", "file"):
        from core.ioc_pivots import _ioc_key
        return family, _ioc_key(v)
    if family == "url":
        from core.ioc_pivots import _url_key
        return family, _url_key(v)
    if family == "ip":
        from core.indicators import _shape
        return family, _shape("ip", v)[0].casefold()
    return family, v.casefold()


@lru_cache(maxsize=4096)
def _account_column(name: str) -> bool:
    from core.table_rows import is_account_column
    return is_account_column(name)


@lru_cache(maxsize=65536)
def _cell_keys(cell: str, account_column: bool = False) -> frozenset[tuple[str, str]]:
    """The keys of the values one cell holds, read by the shared extractor.
    In a column that names accounts (core.table_rows.is_account_column) a
    cell that is one word is also an account's bare name, written without
    a domain; in any other column one word is a word (a task, a provider
    or a product called "update" is not the account of that name)."""
    from core.entities import domains_in, extract
    out = {k for k in (_key(*ent.partition(":")[::2]) for ent in extract(cell)) if k}
    out.update(("domain", d) for d in domains_in(cell))
    one = cell.strip()
    if account_column and one and len(one) <= 64 and not any(ch.isspace() for ch in one):
        out.add(_key("account", one))
    return frozenset(out)


class Principals:
    """The values the case's claims name (``kind:value`` strings), held so
    an event can be asked which of them it holds. A value meets a cell by
    kind, never as a substring of the event's text: the cell is read by
    the extractor a claim's text is read by, and the two sides compare
    keys (_key). The cells are the event's own fields (``facts["fields"]``)
    and its account; the labels a mapper writes into the description, the
    source file's name and the record reference are never read. An event
    without fields (a summary, an event of another producer) is asked by
    the presence rule over its description.

    An account that is an identity of the operating system itself
    (core.indicators.account_is_os_identity: SYSTEM, a service identity,
    the window manager's) is never held, typed or read from a claim's
    text: every machine has it under one name, and a key on that name
    would keep every such row of every host at any time."""

    def __init__(self, values: Iterable[str] = ()) -> None:
        self.keyed: set[tuple[str, str]] = set()
        self.found: dict[str, tuple[str, str, str]] = {}
        for item in values:
            kind, _, value = str(item).partition(":")
            self.add(kind, value)

    def add(self, kind: str, value: str) -> None:
        kind, value = kind.strip().lower(), value.strip()
        if not kind or not value:
            return
        key = _key(kind, value)
        if key is not None:
            from core.indicators import account_is_os_identity
            if key[1] and not (key[0] == "account" and account_is_os_identity(value)):
                self.keyed.add(key)
            return
        if kind == "mac":
            from core.indicators import _shape
            value = _shape("mac", value)[0]
        # What a cell must contain for the presence rule to be worth
        # asking: a path's or key's last component, a pattern without its
        # wildcard, else the value. A MAC is written in several forms.
        needle = "" if kind == "mac" else (
            re.split(r"[\\/]", value.rstrip("\\/"))[-1] if kind in ("path", "registry") else value.lstrip("*"))
        self.found[f"{kind}:{value.casefold()}"] = (_FOUND_KIND.get(kind, kind), value, needle.casefold())

    def __len__(self) -> int:
        return len(self.keyed) + len(self.found)

    def labels(self) -> list[str]:
        return sorted([f"{f}:{k}" for f, k in self.keyed] + list(self.found))

    def held(self, ev: NormalizedTimelineEvent) -> frozenset[str]:
        """The claim values the event holds, as labels."""
        if not self.keyed and not self.found:
            return frozenset()
        from core.indicators import _found
        out: set[str] = set()
        user = (ev.user or "").strip()
        if user:
            key = _key("account", user)
            if key in self.keyed:
                out.add(f"{key[0]}:{key[1]}")
        fields = (ev.facts or {}).get("fields")
        typed = isinstance(fields, dict) and bool(fields)
        named = [(str(k), str(v)) for k, v in fields.items() if v not in (None, "")] if typed \
            else [("", ev.description or "")]
        text = "\n".join(v for _, v in named)
        low = text.casefold()
        # (Only a key the text holds as written is worth reading the cells
        # for. Limit: an address a cell spells out of its canonical form,
        # an IPv6 address not compressed, is not met.)
        wanted = [k for k in self.keyed if k[1] in low]
        if wanted and typed:
            have: set[tuple[str, str]] = set()
            for name, c in named:
                have |= _cell_keys(c, _account_column(name))
            out.update(f"{f}:{k}" for f, k in wanted if (f, k) in have)
        elif wanted:
            # (By the key, not by the value as some claim spelled it: the
            # answer must not depend on which spelling was read first.)
            for f, k in wanted:
                if _found(f, k, text):
                    out.add(f"{f}:{k}")
        for label, (kind, value, needle) in self.found.items():
            if needle in low and _found(kind, value, text):
                out.add(label)
        return frozenset(out)


def focus_sets_from_claims(case_dir: str | Path) -> tuple[set[str], set[str]]:
    """``(hosts, principals)`` of the case's current claims (a withdrawn or
    superseded claim names nothing any more).

    Hosts: a claim's host, its typed host rows, and the case hosts its
    text names. Principals, as ``kind:value``: every typed indicator row
    that is not a third party's, of any type; from the untyped text
    (statement, reasoning, locators) only the kinds that carry an
    investigative handle (core.ioc_pivots.DEMAND_WEIGHT: an account, a
    URL, a domain, a mail address, a hash, an outside address), because a
    file name or a private address in a locator names the log that was
    read, not the attack; a MAC and a serial from the statement alone."""
    path = Path(case_dir) / ".atlas" / "claim_graph.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set(), set()
    from core.claim_graph import is_current_belief
    from core.entities import checkable_entities
    from core.indicators import _case_hosts
    from core.ioc_pivots import DEMAND_WEIGHT, _indicator_weight
    case_hosts = _case_hosts(case_dir)
    hosts: set[str] = set()
    principals: set[str] = set()
    nodes = data.get("nodes") or {}
    for node in nodes.values() if isinstance(nodes, dict) else nodes:
        if not isinstance(node, dict) or (node.get("kind") or "claim") != "claim" or not is_current_belief(node):
            continue
        host = str(node.get("host") or "").strip()
        if host:
            hosts.add(host)
        for row in node.get("indicators") or []:
            if not isinstance(row, dict) or str(row.get("side") or "") == "third_party":
                continue
            kind, value = str(row.get("type") or "").strip().lower(), str(row.get("value") or "").strip()
            if kind == "host" and value:
                hosts.add(value)
            elif kind and value:
                principals.add(f"{kind}:{value}")
        statement = str(node.get("statement") or "")
        text = " ".join([statement, str(node.get("reasoning") or ""), str(node.get("temporal_qualifier") or ""),
                         *(str(e.get(k) or "") for e in node.get("evidence") or [] if isinstance(e, dict)
                           for k in ("locator", "artifact"))])
        for ent in checkable_entities(text, case_hosts):
            kind, _, value = ent.partition(":")
            if kind == "host":
                hosts.add(value)
            elif _indicator_weight(kind, value) >= DEMAND_WEIGHT:
                principals.add(ent)
        principals.update("mac:" + m.group(0).lower().replace("-", ":") for m in _MAC_RE.finditer(statement))
        principals.update("serial:" + s.lower() for s in _SERIAL_RE.findall(statement))
    return hosts, principals


def _is_narrative_anchor(ev: NormalizedTimelineEvent) -> bool:
    et = ev.event_type or ""
    title = (ev.title or "").lower()
    if et == "investigation_finding" or title.startswith("finding "):
        return True
    if (ev.facts or {}).get("claim_id"):
        return True
    return False


class _Window:
    """The incident window as the curation asks it: whether an event lies
    at or after the start of the incident on its host, and whether it is
    routine there. The start is seed.window_start over seed.case_window:
    the window's own start for the host, else the earliest the estate's
    start and the findings' leading times give it (one-sided; the store
    keeps the lead-up around every finding moment).

    Routine: the event's source group (``facts["group"]``, the seed's:
    channel and event id, a file table's extension) has a row before the
    host's start in the tables read, so it is what this host records
    anyway. Novel: the group first shows after the start in a source that
    reaches back before it. A source that itself begins after the start (a
    log rolled over since) cannot show what came before: there a group
    counts as routine from ``min_group`` rows on and as novel below.

    Known limits. With no start (no finding leads with a time the
    pattern reads and no start is typed) there is no window: volume rows without a
    claim value are not shown and stay in the store. A group with no
    recorded first time (an event that came
    from a call's returned row, not from a table) counts as novel. The
    count rule calls a burst of min_group or more attacker rows in a
    rolled log routine: they fold into the routine row, which names their
    kind, count, addresses and users."""

    def __init__(self, window: dict[str, Any] | None, firsts: dict[tuple, list] | None, min_group: int) -> None:
        self.window = window or {}
        self.firsts = firsts or {}
        self.min_group = min_group
        self._starts: dict[str, float | None] = {}
        self._source_first: dict[tuple[str, str], float] = {}
        for (host, source, _group), (first, _n) in self.firsts.items():
            if first is not None and first < self._source_first.get((host, source), float("inf")):
                self._source_first[(host, source)] = first

    def start(self, host: str) -> float | None:
        key = (host or "").casefold()
        if key not in self._starts:
            from plugins.timeline_builder.seed import _secs, window_start
            self._starts[key] = _secs(window_start(self.window, host)) if self.window else None
        return self._starts[key]

    def inside(self, ev: NormalizedTimelineEvent) -> bool:
        start = self.start(ev.host or "")
        if start is None:
            return False
        from plugins.timeline_builder.seed import _secs
        moment = _secs(ev.timestamp)
        return moment is not None and moment >= start

    def routine(self, ev: NormalizedTimelineEvent) -> str:
        """On what basis the event is routine on its host, "" when it is
        not: "before" (its group has a row before the start) or "count"
        (the count rule of a source that begins after the start). The
        routine row states its basis, so the two never share a row."""
        if not self.inside(ev):
            return ""
        facts = ev.facts or {}
        group = facts.get("group")
        if group is None:
            return ""
        host = (ev.host or "").casefold()
        source = str(group).rpartition("|")[0] or str(facts.get("table") or "")
        first, count = self.firsts.get((host, source, str(group))) or (None, 0)
        if first is None:
            return ""
        start = self.start(ev.host)
        if first < start:
            return "before"
        if self._source_first.get((host, source), start) < start:
            return ""
        return "count" if count >= self.min_group else ""


def score_event(
    ev: NormalizedTimelineEvent,
    *,
    host_hit: bool,
    principal_hit: bool,
    asserted: set[EvidenceClass],
    focus: bool,
    in_window: bool = False,
) -> int:
    """Per-event relevance score (0 = drop). ``principal_hit``: the event
    holds a claim value; ``host_hit``: its host is a claim's; ``in_window``:
    it lies at or after the start of the incident on its host."""
    if _is_narrative_anchor(ev):
        return 100

    et = ev.event_type or ""
    title = (ev.title or "").lower()
    cls, _producer = classify_event(
        et,
        source_identifier=ev.source_identifier or "",
        source_artifact=ev.source_artifact or "",
        title=ev.title or "",
    )
    class_asserted = cls in asserted or (
        cls == EvidenceClass.MALWARE_EXECUTION and EvidenceClass.EXECUTION in asserted
    )

    if et == "event_chain_summary" or CHAIN_SUMMARY_TITLE in title:
        if not focus:
            return 40
        return 75 if principal_hit else 0

    if principal_hit:
        return 85

    # What a machine recorded from the start of the incident on it, of any
    # type and whoever the row names (an attacker's tool runs as SYSTEM
    # and names no account a claim holds). The fold decides how much of it
    # prints: a new kind of record stays visible, the routine is counted.
    if in_window:
        return 62

    if not focus:
        # Pre-claim orientation: keep corroborative + auth samples, not bulk process/file
        if et in CORROBORATIVE_EVENT_TYPES:
            return 60
        if et in {
            "successful_logon", "failed_logon", "network_logon",
            "explicit_credential_logon",
        } or "logged on" in title or "credential" in title:
            return 55
        if et in VOLUME_EVENT_TYPES:
            return 0
        return 30

    # Focus exists: outside the window a volume row needs a claim value;
    # the host alone keeps only the types that are an act each.
    if host_hit and class_asserted:
        return 0 if et in VOLUME_EVENT_TYPES else 70

    if host_hit and et in CORROBORATIVE_EVENT_TYPES:
        return 68

    if host_hit and cls == EvidenceClass.USB_DEVICE:
        return 72

    return 0


def _chain_weights(working: list[NormalizedTimelineEvent], kept: list[NormalizedTimelineEvent],
                   bulk_types: frozenset[str] | None = None,
                   ) -> tuple[dict[int, int], dict[int, NormalizedTimelineEvent]]:
    """``({id(event): events it stands for}, {id(event): its chain summary})``
    for the last kept row of each collapsed chain of one actor (a "fine"
    chain: its key holds type, host, user and source, so the rows the
    collapse left out belong where that row belongs). A fold that takes
    the row counts the whole chain. Estate-wide bulk chains span hosts and
    are not attributed. ``bulk_types``: the set the collapse ran with (a
    case file may change it); with another set a row's key is not its
    chain's, and the chain's count would be lost without a word."""
    chains: dict[tuple, NormalizedTimelineEvent] = {}
    for ev in working:
        key = (ev.facts or {}).get("chain_key")
        if (ev.event_type or "") == "event_chain_summary" and key and key[0] == "fine":
            chains[(tuple(key), ev.timestamp)] = ev
    weights: dict[int, int] = {}
    carried: dict[int, NormalizedTimelineEvent] = {}
    if chains:
        for ev in kept:
            if is_summary(ev):
                continue
            summary = chains.pop((tuple(chain_key(ev, bulk_types=bulk_types)), ev.timestamp), None)
            if summary is not None:
                weights[id(ev)] = 1 + int((summary.facts or {}).get("omitted") or 0)
                carried[id(ev)] = summary
    return weights, carried


def curate_relevant_events(
    events: Iterable[NormalizedTimelineEvent],
    *,
    case_dir: str | Path | None = None,
    focus_hosts: set[str] | None = None,
    focus_principals: set[str] | None = None,
    asserted_classes: set[EvidenceClass] | None = None,
    enabled: bool = True,
    max_unmatched_noise: int = 0,
    aggregate: bool = True,
    aggregate_min_group: int = 8,
    aggregate_bucket_seconds: int = 86400,
    host_starts: dict[str, str] | None = None,
    window: dict[str, Any] | None = None,
    group_firsts: dict[tuple, list] | None = None,
    bulk_types: frozenset[str] | None = None,
) -> tuple[list[NormalizedTimelineEvent], dict]:
    """Filter collapsed events down to investigation-relevant rows, then
    fold them. ``focus_principals``: ``kind:value`` strings (Principals).
    ``window``: the incident window (core.incident_window.incident_window's
    result), or ``host_starts`` ({host: start}) for the same without an
    estate start. ``group_firsts``: the seed's record of when each source
    group of a host first shows (seed.group_firsts). ``bulk_types``: the
    bulk event types the chain collapse ran with (_chain_weights)."""
    ordered = list(events)
    if not enabled:
        return ordered, {
            "enabled": False,
            "input_events": len(ordered),
            "output_events": len(ordered),
            "dropped": 0,
            "mode": "passthrough",
        }

    hosts = set(focus_hosts or ())
    stated = set(focus_principals or ())
    if case_dir is not None and not hosts and not stated:
        hosts, stated = focus_sets_from_claims(case_dir)
    principals = Principals(stated)
    focus = bool(hosts or len(principals))
    if window is None and host_starts:
        window = {"hosts": {h: [(s, "")] for h, s in host_starts.items() if s}, "estate": None}
    win = _Window(window, group_firsts, aggregate_min_group)

    if asserted_classes is None:
        texts: list[str] = []
        if case_dir is not None:
            texts = narrative_texts_from_case(case_dir)
        if not texts:
            # Fall back to event titles already seeded from findings
            texts = [
                f"{e.title} {e.description}"
                for e in ordered
                if _is_narrative_anchor(e)
            ]
        asserted = classes_from_narrative(texts)
    else:
        asserted = set(asserted_classes)

    from core.claim_graph import same_host
    host_hits: dict[str, bool] = {}
    held_of: dict[int, frozenset[str]] = {}

    def on_focus_host(ev: NormalizedTimelineEvent) -> bool:
        name = ev.host or ""
        if name not in host_hits:
            host_hits[name] = bool(name) and any(same_host(h, name) for h in hosts)
        return host_hits[name]

    def held(ev: NormalizedTimelineEvent) -> frozenset[str]:
        if id(ev) not in held_of:
            held_of[id(ev)] = frozenset() if _is_narrative_anchor(ev) else principals.held(ev)
        return held_of[id(ev)]

    def cls_of(ev: NormalizedTimelineEvent) -> tuple[EvidenceClass, str]:
        return classify_event(ev.event_type or "", source_identifier=ev.source_identifier or "",
                              source_artifact=ev.source_artifact or "", title=ev.title or "")

    kept: list[NormalizedTimelineEvent] = []
    dropped = 0
    unmatched_noise = 0
    scores_kept: list[int] = []
    producers_kept: set[str] = set()

    for ev in ordered:
        sc = score_event(ev, host_hit=on_focus_host(ev), principal_hit=bool(held(ev)), asserted=asserted,
                         focus=focus, in_window=win.inside(ev))
        if sc > 0:
            kept.append(ev)
            scores_kept.append(sc)
            producers_kept.add(cls_of(ev)[1])
            continue

        if not focus and unmatched_noise < max_unmatched_noise:
            kept.append(ev)
            unmatched_noise += 1
            continue
        dropped += 1

    # Coverage pass: for each asserted class, if we have *any* events of that
    # class on a focus host in the working set but kept none, promote the
    # highest-signal samples (a claim value first, else first chronologically).
    kept_ids = {id(e) for e in kept}
    kept_classes = {cls_of(e)[0] for e in kept}
    by_class: dict[EvidenceClass, list[NormalizedTimelineEvent]] = {}
    if asserted - kept_classes:
        for ev in ordered:
            cls = cls_of(ev)[0]
            if cls in asserted and cls not in kept_classes and (on_focus_host(ev) or not focus):
                by_class.setdefault(cls, []).append(ev)

    coverage_promoted = 0
    for cls in asserted:
        candidates = by_class.get(cls) or []
        candidates.sort(key=lambda e: (0 if held(e) else 1, e.timestamp or ""))
        for ev in candidates[:3]:
            if id(ev) in kept_ids:
                continue
            kept.append(ev)
            kept_ids.add(id(ev))
            coverage_promoted += 1
            dropped = max(0, dropped - 1)

    # A collapsed chain's summary belongs beside the chain's rows: when the
    # chain's last row is kept, its "~N more" row is kept whatever its own
    # score, or the rows shown would pass for all there were.
    weights, carried = _chain_weights(ordered, kept, bulk_types)
    for summary in carried.values():
        if id(summary) not in kept_ids:
            kept.append(summary)
            kept_ids.add(id(summary))
            dropped = max(0, dropped - 1)

    # The fold, over what was kept (promoted rows included). A row with no
    # claim value that is routine on its host and of a volume type goes to
    # its host's one routine row; every other row to the general fold,
    # where a group below aggregate_min_group stays whole (a first account
    # creation, a first service).
    agg_stats: dict = {"enabled": False}
    if aggregate and kept:

        def key(ev: NormalizedTimelineEvent) -> tuple | None:
            general = fold_key(ev, aggregate_bucket_seconds, held(ev))
            if general is not None and not held(ev) and (ev.event_type or "") in VOLUME_EVENT_TYPES:
                basis = win.routine(ev)
                if basis:
                    return routine_key(ev, basis)
            return general

        folded: set[int] = set()
        kept, agg_stats = aggregate_storms(
            kept, min_group_size=aggregate_min_group, bucket_seconds=aggregate_bucket_seconds, key=key,
            weight=lambda ev: weights.get(id(ev), 1), folded=folded)
        # A chain whose last row a summary took is counted in that summary:
        # its own "~N more" row would state the same events a second time.
        counted = {id(carried[i]) for i in folded if i in carried}
        kept = [e for e in kept if id(e) not in counted]
        agg_stats.update(enabled=True, chains_counted=len(counted), output_events=len(kept))

    kept.sort(key=lambda e: (e.timestamp or "", e.host or "", e.event_type or ""))
    labels = principals.labels()
    stats = {
        "enabled": True,
        "mode": "narrative_score",
        "input_events": len(ordered),
        "output_events": len(kept),
        "dropped": dropped,
        "focus_token_count": len(hosts) + len(labels),
        "focus_hosts_sample": sorted(hosts)[:15],
        "focus_principals_sample": labels[:15],
        "asserted_classes": sorted(c.value for c in asserted),
        "producers_kept": sorted(producers_kept)[:40],
        "coverage_promoted": coverage_promoted,
        "aggregate": agg_stats,
        "score_min_kept": min(scores_kept) if scores_kept else 0,
        "score_max_kept": max(scores_kept) if scores_kept else 0,
    }
    return kept, stats

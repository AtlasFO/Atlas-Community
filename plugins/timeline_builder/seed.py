"""The seed: the one producer of the timeline store.

Nothing reads the store between tool calls (its readers are the report's
evidence resolver and the curated export), so nothing writes it then. When
a report is assembled the seed brings the store up to date from two
sources: the case's tables (parser outputs and the tables calls read),
each read whole through the table tools' row iterator, and the trace,
whose calls say which rows the analyst was shown.

Which events a table keeps is decided by the times the findings state,
never by position in the file. The unit is an event at its own time. Its
host's moments (_Seed.moments_of: the times the current findings about
the host state or type, core.incident_window.finding_moments, and the
incident window's starts; those of findings about no one host anchor
every host; a host with none of its own takes all the case's) split the
time line: an event lies in the lane (host, source group, nearest
moment) and its key is (distance, own time, content number, row, place
among its row's events). The order of keeping (_ordered): a table's
hosts take turns, so they share it max-min; inside a host two parts take
turns and share the host's part max-min, what one does not use going to
the other. The kinds' part holds each source group's (a channel and event
id, a file extension) nearest event, the groups nearest a moment first,
so a kind of record with a million rows never takes the place of another
kind's one row while the kinds need no more than half; the moments' part
holds every other event, each moment in turn its next nearest, so in
that part no event comes before a nearer one of its own moment (a kind's
second event never before a denser kind's nearer ones at that moment),
while a moment with few near events fills its turns with farther ones.
A table keeps the first of that order up
to its share; no place stays empty while an event is left out. Events
with no readable time come after every timed one. A case
whose findings state no time ranks by the table file's own time (newest
first) and says so. The store holds ``max_store_events`` events, shared
between the tables max-min: every table keeps all it has up to an equal
share, and what a small table does not use goes to the larger ones
(_level). The seed also records, per table, host and group, when the
group first shows and how many rows it has (``firsts``): the curation
tells a host's routine from what is new by it. What a table
wants is known only once it was read, so a pass reads the tables it must
read, then gives each the share the wants now known make, trims a table
that holds more (no read) and reads again, in the same pass, a cut table
whose share grew. A row a call returned is kept beside that bound, as its
table's record when it still is that record, else as the row the call
showed.

A read streams every row (_Keeper, exact whatever the file's order) by
the times its reader says the row's events carry (the reader's
``moments``), maps the rows held once and ranks their events again by
each one's own time, from what the stream saw: an event at or beyond
what its moment gave up never takes a place, so a held row the mapper
gives no event leaves its place empty (``Unmapped``). The coverage
file's ``HeldSpans`` name, per host, the stretches around its moments in
which no event of the mapped types was left out by either part (the
rows the include rules refuse or that state no time are counted in
``NotAdmitted``); a trim only narrows them.

A table is read again only when something its selection rests on changed:
its own content, the moments of a host its rows name while the bound left
events of it out, or a share that grew. A row a call returned since is
joined by reading the table only as far as that row. A table that cannot
be opened keeps the events it gave up to its share, like any table, and
its pinned rows whole; what a smaller share trims of it no read brings
back (the seed cannot tell an unmounted source from one removed for
good, so such a table holds no claim above the others). One whose read
fails part way keeps the rows before the fault and says where it stopped.
``reports/master_timeline.coverage.tsv`` says per table what was read,
kept and left out.
"""
from __future__ import annotations

import bisect
import fcntl
import json
import math
import os
import zlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from plugins.timeline_builder.builder import TimelineBuilder
from plugins.timeline_builder.config import TimelineConfig
from plugins.timeline_builder.mapper.dispatch import skips_tool
from plugins.timeline_builder.mapper.forensic import MapContext, map_record
from plugins.timeline_builder.mapper.readers import (
    _HOST_COLS,
    _present,
    read_inline_rows,
    reader_for_path,
    source_grouper,
)
from plugins.timeline_builder.models import NormalizedTimelineEvent

# The shape of seeded.json and of the events' ``facts`` the seed relies on.
# A store written under another number (or by the per-call hook that came
# before the seed, which kept no record at all) is not built on: the seed
# runs in full. 3: events carry their fields and source group
# (``facts["fields"]``, ``facts["group"]``), a table's record its groups'
# first times. 4: events carry their order's tie (``facts["tie"]``: content
# number, place among the row's events, lane host, 1 when it is its group's
# nearest, the kinds' part), a table's record the
# moments it was ranked by (``anchors``, the file's ``mtime``) and its
# held spans.
FORMAT = 4
_STATE = "seeded.json"
_LOCK = "seed.lock"
_TABLE_SUFFIXES = (".csv", ".tsv")
_EPOCH = datetime(1970, 1, 1)
COVERAGE_COLUMNS = ("Table", "Host", "RowsRead", "EventsHeld", "LeftOut", "HeldSpans", "Pinned",
                    "ShownOnly", "Status", "NotAdmitted", "Unmapped")


def _secs(text: Any) -> float | None:
    """A time cell as seconds since 1970 (UTC), or None. ISO forms take the
    standard library's parser (a parser table's millions of rows are
    written that way); any other form the program's one time parser."""
    t = str(text or "").strip()
    if not t:
        return None
    try:
        dt = datetime.fromisoformat(t)
    except ValueError:
        from core.evidence_index import _parse_timestamp
        from core.table_rows import epoch_moment
        iso = _parse_timestamp(t) or epoch_moment(t)
        if not iso:
            return None
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return None
    # The offset is taken off the span, not the datetime: a moment at the
    # calendar's edge (year 1 east of UTC, year 9999 west of it) has a UTC
    # time no datetime can hold, and its span from 1970 is still exact.
    offset = dt.utcoffset()
    if offset is None:
        return (dt - _EPOCH).total_seconds()
    return (dt.replace(tzinfo=None) - _EPOCH - offset).total_seconds()


def _level(wants: list[float], bound: int) -> int:
    """The share max-min gives each table that wants more than it: the
    largest L with sum(min(want, L)) <= bound; a table that wants less
    keeps all it wants. What L leaves over (less than one event per table
    it cuts) stays unused, so tables that want alike get alike whatever
    order they were read in, and a pass never reads a table again for the
    one event an order would move. ``bound`` when every want fits; a want
    nobody knows yet (a table not read) is ``inf``."""
    budget, rest = bound, len(wants)
    for w in sorted(wants):
        if w * rest > budget:
            return int(budget // rest)
        budget, rest = budget - w, rest - 1
    return bound


def _crc(row: dict) -> int:
    """A row's content number: crc32 of its cells, so two file orders of one
    table rank alike; the row number decides only between rows equal in
    every cell (and, by chance, between two whose numbers collide)."""
    return zlib.crc32("\x1f".join(map(str, row.values())).encode("utf-8", "replace"))


def _nearest(moments: list[float], t: float) -> float:
    """The moment of a sorted, non-empty list nearest to ``t``; of two alike
    the earlier."""
    i = bisect.bisect_left(moments, t)
    if i == 0:
        return moments[0]
    if i == len(moments):
        return moments[-1]
    a, b = moments[i - 1], moments[i]
    return a if t - a <= b - t else b


def _least(items) -> dict[tuple, tuple]:
    """Per (host, group) the least key of ``(key, lane, payload)`` items."""
    mins: dict[tuple, tuple] = {}
    for key, lane, _p in items:
        if lane[:2] not in mins or key < mins[lane[:2]]:
            mins[lane[:2]] = key
    return mins


def _ordered(items, mins: dict | None = None, seen: dict | None = None) -> list[tuple]:
    """``(key, lane, payload)`` items (``lane`` = (host, group, moment)) in
    the order of keeping (the module's words). Per host, two parts take
    turns, the kinds' first, and when one runs out the other goes on: the
    kinds' part is each group's nearest item (the group's least key,
    ``mins``), nearest first; the moments' part is every other item, by its
    place among its moment's items, then its key. Hosts take turns by
    place; of two at one place, the first by name (a tie of content here
    would let an arrival bring back what a cut gave up). Keys are unique in
    a table. ``mins`` (per (host, group) the least key) and ``seen`` (per
    host the items offered) default to the items' own; a keeper that gave
    items up passes what it saw, so places are those of the whole table.
    The first n of this order are what a keeper of bound n holds of the
    same items, so a trim of what is held equals a read under the smaller
    share when it is given the held items' firsts."""
    mins = _least(items) if mins is None else mins
    # A first's place among its host's firsts is read off ``mins``, so it
    # holds when a keeper gave up firsts nearer than it.
    kinds: dict[Any, list] = {}
    for (host, _group), key in mins.items():
        kinds.setdefault(host, []).append(key)
    for keys in kinds.values():
        keys.sort()
    hosts: dict[Any, tuple[list, dict]] = {}
    for item in items:
        firsts, lanes = hosts.setdefault(item[1][0], ([], {}))
        if mins.get(item[1][:2]) == item[0]:
            firsts.append(item)
        else:
            lanes.setdefault(item[1][2], []).append(item)
    out: list = []
    for host, (firsts, lanes) in hosts.items():
        rest = []
        for members in lanes.values():
            members.sort(key=lambda it: it[0])
            rest.extend(((rank, it[0]), it) for rank, it in enumerate(members))
        rest.sort(key=lambda m: m[0])
        keys = kinds.get(host, [])
        n_b = seen[host] - len(keys) if seen is not None and host in seen else len(rest)
        for it in firsts:
            i = bisect.bisect_left(keys, it[0])
            out.append((i + min(i, n_b), host, it))
        out.extend((j + min(j + 1, len(keys)), host, it) for j, (_o, it) in enumerate(rest))
    out.sort(key=lambda m: m[:2])
    return [it for _place, _host, it in out]


class _Keeper:
    """_ordered streamed: of the events offered, it holds the first
    ``bound`` of the order of keeping whatever order they come in. Events
    are gathered and, whenever half a bound more than the bound is held,
    cut to the first ``bound`` of _ordered under what was offered
    (``mins``, ``seen``). Exact because, as events arrive, a part's k-th
    key and a moment's k-th key only fall and the counts only grow, so an
    event's place only falls back and what a cut gave up never returns; the
    one event that can move forward, a group's nearest when a nearer one
    comes and puts it in the moments' part, is held past the bound until
    the last cut while it is nearer than what its moment gave up (beyond
    that it can come back in neither part, so memory stays the bound and
    the firsts inside the moments' reach).
    ``marks``: per (host, moment) the nearest key its moments' part gave
    up; an event beyond it that is not its group's nearest is refused at
    once. ``gone``: per (host, moment) the nearest distance given up by
    either part (the held spans)."""

    def __init__(self, bound: int, marks: dict | None = None, mins: dict | None = None,
                 seen: dict | None = None) -> None:
        self.bound = max(0, int(bound))
        self.left = 0
        self.marks: dict[tuple, tuple] = dict(marks or {})
        self.mins: dict[tuple, tuple] = dict(mins or {})
        self.seen: dict[Any, int] = dict(seen or {})
        self.gone: dict[tuple, float] = {}
        self.items: list[tuple] = []
        self._room = self.bound + self.bound // 2 + 1024

    def offer(self, lane: tuple, key: tuple, payload: Any, new: bool = True) -> None:
        """``new``: an event not offered before (a keeper that ranks again
        what an earlier one held passes False: its counts are the earlier
        one's)."""
        if new:
            self.seen[lane[0]] = self.seen.get(lane[0], 0) + 1
        least = self.mins.get(lane[:2])
        if least is None or key < least:
            self.mins[lane[:2]] = key
        elif key > least:
            mark = self.marks.get((lane[0], lane[2]))
            if mark is not None and key >= mark:
                self.left += 1
                return
        self.items.append((key, lane, payload))
        if len(self.items) > self._room + len(self.mins):
            self._cut()

    def _cut(self, last: bool = False) -> None:
        live = []
        for it in self.items:
            key, lane, _p = it
            mark = self.marks.get((lane[0], lane[2]))
            if mark is not None and key >= mark and self.mins.get(lane[:2]) != key:
                self.left += 1                   # a group's former nearest, beyond what its moment gave up
            else:
                live.append(it)
        kept: list[tuple] = []
        for n, it in enumerate(_ordered(live, self.mins, self.seen)):
            key, lane, _p = it
            first = self.mins.get(lane[:2]) == key
            at = (lane[0], lane[2])
            mark = self.marks.get(at)
            if n < self.bound or (first and not last and (mark is None or key < mark)):
                kept.append(it)
                continue
            self.left += 1
            if not first and (mark is None or key < mark):
                self.marks[at] = key
            if lane[2] is not None:
                self.gone[at] = min(self.gone.get(at, math.inf), key[0])
        self.items = kept

    def held(self) -> list[tuple]:
        """``(key, lane, payload)`` of the events held, in the order of keeping."""
        self._cut(last=True)
        return self.items


def _spans(given: dict[tuple, float], anchors: dict[str, list[float]],
           extent: dict[str, list[float]]) -> dict[str, list[list[float]]]:
    """Per host, the stretches of time in which no event of the table was
    left out, in seconds: around each of its moments, to one second short
    of the nearest distance given up at that moment by either part
    (``given``, per (host, moment)), inside the moment's own part of the
    time line (to the midpoints of its neighbours; a point at a midpoint is
    the earlier moment's) and inside the host's first and last event
    (``extent``). A moment that gave nothing up holds its whole part; one
    cut inside its own second holds none. Event times are whole seconds."""
    out: dict[str, list[list[float]]] = {}
    for host, (first, last) in extent.items():
        ms = anchors.get(host) or []
        spans: list[list[float]] = []
        for i, m in enumerate(ms):
            lo = math.floor((ms[i - 1] + m) / 2) + 1 if i else first
            hi = math.floor((m + ms[i + 1]) / 2) if i + 1 < len(ms) else last
            d = given.get((host, m), math.inf)
            if d < math.inf:
                lo, hi = max(lo, m - d + 1), min(hi, m + d - 1)
            lo, hi = max(lo, first), min(hi, last)
            if lo > hi:
                continue
            if spans and lo <= spans[-1][1] + 1:
                spans[-1][1] = max(spans[-1][1], hi)
            else:
                spans.append([lo, hi])
        if spans:
            out[host] = spans
    return out


def _cut_spans(old: dict[str, list], new: dict[str, list]) -> dict[str, list[list[float]]]:
    """The spans of ``old`` that ``new`` also holds, per host: a trim
    narrows what a read could claim, never widens it."""
    out: dict[str, list[list[float]]] = {}
    for host, a in old.items():
        b, i, j, cut = new.get(host) or [], 0, 0, []
        while i < len(a) and j < len(b):
            lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
            if lo <= hi:
                cut.append([lo, hi])
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        if cut:
            out[host] = cut
    return out


def _stamp(seconds: float) -> str:
    try:
        return (_EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")
    except OverflowError:                        # beyond the calendar: the count itself
        return f"{int(seconds)} s from 1970"


def span_text(spans: dict[str, list]) -> str:
    """The coverage file's HeldSpans: ``from/to`` per span, the host before
    each when the table's rows name several."""
    several = len(spans) > 1
    return "; ".join(f"{host + ' ' if several else ''}{_stamp(lo)}/{_stamp(hi)}"
                     for host in sorted(spans) for lo, hi in spans[host])


def window_start(window: dict[str, Any], host: str) -> Any:
    """Where the curated timeline's window opens on ``host`` (case_window's
    result): the window's own start for the host it is
    (core.claim_graph.same_host, so a log's full name finds the case's
    label), which wins where stated; else the earliest of the estate's
    start, the leading times of the current findings naming the host and
    those of the findings naming no host (``finding_starts``); else the
    earliest leading time of any current finding; else None. One-sided:
    the lead-up before it keeps only rows a finding's values or classes
    hold (curate.score_event), while the store keeps it around every
    moment."""
    from core.claim_graph import same_host
    found = next((s[0][0] for h, s in (window.get("hosts") or {}).items()
                  if s and host and same_host(h, host)), None)
    if found is not None:
        return found
    starts = window.get("finding_starts") or {}
    near = [t for h, t in starts.items() if t and (not h or (host and same_host(h, host)))]
    near += [window["estate"][0]] if window.get("estate") else []
    near = near or [t for t in starts.values() if t]
    timed = [(s, t) for t in near for s in [_secs(t)] if s is not None]
    return min(timed)[1] if timed else None


def case_window(case_dir: str | Path) -> dict[str, Any]:
    """The case's incident window (core.incident_window.incident_window)
    with the moments of its current findings (``moments``:
    finding_moments, what the store ranks by) and their leading times
    (``finding_starts``, where the curated window opens on a host with no
    start of its own); empty when there is no graph."""
    try:
        from core.claim_graph import load_graph
        from core.incident_window import (
            finding_moments,
            finding_starts,
            incident_window,
        )
        graph = load_graph(case_dir)
    except Exception:  # noqa: BLE001 - no graph: no moment, the file's own time ranks
        return {"hosts": {}, "estate": None}
    try:
        window = dict(incident_window(graph, case_dir=case_dir))
    except Exception:  # noqa: BLE001 - the findings' times still rank
        window = {"hosts": {}, "estate": None}
    try:
        window.update(moments=finding_moments(graph), finding_starts=finding_starts(graph))
    except Exception:  # noqa: BLE001 - no moments: the file's own time ranks
        window.update(moments={}, finding_starts={})
    return window


def group_firsts(case_dir: str | Path) -> dict[tuple[str, str, str], list]:
    """``{(host, source, group): [first time in seconds or None, rows]}``
    from the store's record: when each source group of a host first shows
    in the tables read, and how many rows it has. The source is the
    group's own (an event table's channel, the same in whichever table it
    was exported to) or, for a group that names none, its table."""
    try:
        tables = json.loads((Path(case_dir) / "reports" / ".timeline_build" / _STATE).read_text(
            encoding="utf-8")).get("tables") or {}
    except (OSError, ValueError, AttributeError):
        return {}
    out: dict[tuple[str, str, str], list] = {}
    for name, t in tables.items():
        for host, groups in (t.get("firsts") or {}).items():
            for group, (first, rows) in groups.items():
                key = (str(host).casefold(), group.rpartition("|")[0] or name, group)
                have = out.get(key)
                if have is None:
                    out[key] = [first, rows]
                else:
                    have[0] = first if have[0] is None else have[0] if first is None else min(first, have[0])
                    have[1] += rows
    return out


def _joins(record: dict, shown: dict) -> bool:
    """Whether a row a call returned is this record of its table: every
    cell of the record short enough to be returned whole
    (tools.tabular._CELL_CAP) equals the returned cell of that column, and
    one such cell holds a value. A column the call did not return (absent,
    or left empty by a column projection) decides nothing. A row number
    alone does not make two rows one record: a table rewritten since the
    call, or a search that numbered its hits by line, names another record
    by the same number."""
    from tools.tabular import _CELL_CAP
    same = False
    for column, value in record.items():
        have = shown.get(column)
        if have in (None, "") or len(str(value)) > _CELL_CAP:
            continue
        if str(have) != str(value):
            return False
        same = same or bool(str(value))
    return same


def _pin_key(row: dict, by_sheet: bool) -> tuple | None:
    """Where a returned row says it stands in its table: its number in the
    whole file, or within its sheet when the call named one (the table
    tools count ``_row`` from 1 per call)."""
    place = row.get("_row")
    if not (isinstance(place, int) or str(place).isdigit()):
        return None
    return ("s", str(row.get("_sheet") or ""), int(place)) if by_sheet else ("g", "", int(place))


def _with_kept(fresh: list[NormalizedTimelineEvent], kept: list[NormalizedTimelineEvent]) -> list:
    """A read's pinned events, then those kept from before for rows it did
    not pin. A row has two pin keys (its number in the file and in its
    sheet), so a row pinned before under one and now under the other is
    one event: the fresh one, with the calls of both."""
    by_key = {ev.store_key(): ev for ev in fresh}
    out = list(fresh)
    for ev in kept:
        twin = by_key.get(ev.store_key())
        if twin is None:
            out.append(ev)
        else:
            twin.facts["calls"] = sorted({*twin.facts.get("calls", []), *((ev.facts or {}).get("calls") or [])})
    return out


class _Seed:
    def __init__(self, root: Path, builder: TimelineBuilder) -> None:
        self.root, self.builder = root, builder
        self.cfg = TimelineConfig.load(root)
        self.state_path = builder.build_dir / _STATE
        self.reads = 0                                   # tables opened to read rows in this pass
        self._moments: dict[str, list[float]] = {}
        self._window: dict[str, Any] | None = None
        self._calls: dict[int, dict] | None = None
        self.named: dict[str, str] = {}
        self.named_through = 0
        self._py_actions: set | None = None

    # -- inputs ---------------------------------------------------------

    def calls(self) -> dict[int, dict]:
        if self._calls is None:
            try:
                from core.evidence_resolver import _trace_calls
                self._calls = dict(_trace_calls(self.root))
            except Exception:  # noqa: BLE001 - no trace: the tables still seed
                self._calls = {}
        return self._calls

    def window(self) -> dict[str, Any]:
        if self._window is None:
            self._window = case_window(self.root)
        return self._window

    def moments_of(self, host: str) -> list[float]:
        """The moments ``host``'s events are ranked by, as sorted seconds:
        the findings' moments for every entry that is the host
        (core.claim_graph.same_host) and every start the window states for
        it, with those of the findings about no one host; a host with none
        of its own (a table naming no host included) takes all the case's.
        Empty only when the case states no time at all."""
        key = str(host or "").strip().casefold()
        if key not in self._moments:
            from core.claim_graph import same_host
            w = self.window()
            entries = [(h, [s[0] for s in starts or []]) for h, starts in (w.get("hosts") or {}).items()]
            entries += [(h, list(times or [])) for h, times in (w.get("moments") or {}).items()]
            every, own = [], []
            for h, times in entries:
                every += times
                if h and key and same_host(h, host):
                    own += times
            every += [w["estate"][0]] if w.get("estate") else []
            chosen = own + list((w.get("moments") or {}).get("") or []) if own else every
            self._moments[key] = sorted({s for s in map(_secs, chosen) if s is not None})
        return self._moments[key]

    def load_state(self) -> dict[str, Any]:
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(state, dict) and state.get("format") == FORMAT and self.builder.events_path.is_file():
                return state
        except (OSError, ValueError):
            pass
        return {}

    # -- the tables -----------------------------------------------------

    def tables(self, state: dict[str, Any]) -> dict[str, str]:
        """``{name: path}`` of the tables to seed from, named as the case
        names them (core.provenance.case_form): the parser outputs under
        analysis/ and exports/, the tables the output ledger records at any
        depth, and the tables trace calls read (found once per call and
        remembered)."""
        from core.provenance import case_form, load_ledger, path_tokens
        from tools.tabular import _kind
        found: dict[str, str] = {}

        def add(path: str | Path) -> None:
            p = str(path)
            # (The timeline and its coverage table are this addon's own
            # output, never its input.)
            if not os.path.basename(p).startswith("master_timeline.") and os.path.isfile(p):
                found.setdefault(case_form(p, self.root), p)

        for sub in ("analysis", "exports"):
            base = self.root / sub
            if base.is_dir():
                for pattern in ("*.csv", "*.tsv", "*/*.csv", "*/*.tsv"):
                    for p in sorted(base.glob(pattern)):
                        add(p)
        for rel in load_ledger(self.root):
            if rel.lower().endswith(_TABLE_SUFFIXES):
                add(self.root / rel)
        named = dict(state.get("named") or {})
        seen = int(state.get("named_through") or 0)
        for cid in sorted(c for c in self.calls() if c > seen):
            entry = self.calls()[cid]
            if not str(entry.get("cmd") or "").startswith("<py>:table_"):
                continue
            try:
                tokens = path_tokens(entry, self.root)
            except Exception:  # noqa: BLE001
                tokens = []
            for token in tokens:
                p = token if os.path.isabs(token) else str(self.root / token)
                try:
                    if os.path.isfile(p) and _kind(p):
                        named[case_form(p, self.root)] = p
                except Exception:  # noqa: BLE001
                    continue
        self.named, self.named_through = named, max([seen, *self.calls()])
        for p in named.values():
            add(p)
        return found

    def origin(self, name: str, path: str, listed: dict[str, str]) -> tuple[str, str]:
        """``(status, host)`` of a listed table before it is read: "own"
        for a table the ledger records as the run's own writing (a model's
        script, the analyst's list), "spill" for a table whose producing
        call read another listed table (a query's saved rows are that
        table's rows again), else "" with the one host behind it."""
        from core.provenance import call_provenance, case_form, table_origin
        try:
            origin = table_origin(path, self.root, self.calls())
        except Exception:  # noqa: BLE001
            return "", ""
        if origin["class"] == "own" and origin["recorded"]:
            return "own", ""
        producer = self.calls().get(origin["call"]) if isinstance(origin["call"], int) else None
        if producer is not None:
            try:
                read = {case_form(p, self.root) for p in call_provenance(producer, self.root)["paths"]}
            except Exception:  # noqa: BLE001
                read = set()
            if (read - {name}) & set(listed):
                return "spill", ""
        return "", origin["host"]

    # -- the trace ------------------------------------------------------

    def recorded(self, entry: dict) -> bool:
        """Whether the action an executor entry ran in left a Python entry
        of the tool (its result record, or its failure): that entry holds
        what the tool returned. An action with none (the record is not
        written when an input was cut or read in part) returned what its
        executor entries printed."""
        if self._py_actions is None:
            self._py_actions = {e.get("action_id") for e in self.calls().values()
                                if str(e.get("cmd") or "").startswith("<py>:") and e.get("action_id")}
        return bool(entry.get("action_id")) and entry.get("action_id") in self._py_actions

    def returned(self, cid: int) -> tuple[str, bool, list[dict]]:
        """``(table, named a sheet, rows)`` of a call that returned rows:
        the one table it read (as the case names it; "" for none) and its
        mapping rows, read from the saved result by the reader the report
        uses (core.evidence_resolver._call_rows). A tool's Python entry, or
        an executor entry of an action that left none (recorded); a failed
        entry returned nothing."""
        from core.evidence_resolver import _call_rows
        from core.provenance import case_form
        entry = self.calls().get(cid)
        cmd = str((entry or {}).get("cmd") or "")
        if not isinstance(entry, dict) or entry.get("success") is False:
            return "", False, []
        if skips_tool(cmd[5:] if cmd.startswith("<py>:") else str(entry.get("mcp_tool") or "")) \
                or (not cmd.startswith("<py>:") and self.recorded(entry)):
            return "", False, []
        try:
            rows = [r for r in _call_rows(self.root, entry)[0] if isinstance(r, dict)]
        except Exception:  # noqa: BLE001
            return "", False, []
        args = entry.get("args")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {}
        args = args if isinstance(args, dict) else {}
        path = str(args.get("path") or "")
        return (case_form(path, self.root) if path else ""), bool(args.get("sheet")), rows

    def produced(self, cid: int, listed: dict[str, str]) -> bool:
        """Whether call ``cid`` wrote a listed table: the rows it returned
        are that table's (a parser's preview of its own output), and the
        table is read itself."""
        from core.provenance import load_ledger
        ledger = load_ledger(self.root)
        return any((ledger.get(name) or {}).get("call") == cid for name in listed)

    def returned_row(self, old: dict, key: tuple) -> dict | None:
        """The row earlier calls returned at ``key`` of a table, read again
        from the trace: ``{"row", "calls"}``, None when no call of the
        table's record returns it any more (the trace is gone)."""
        found: dict | None = None
        for cid in old.get("pin_calls") or []:
            _table, by_sheet, rows = self.returned(int(cid))
            for row in rows:
                if _pin_key(row, by_sheet) == key:
                    found = found or {"row": row, "calls": []}
                    found["calls"].append(int(cid))
        return found

    def shown_events(self, cid: int, table: str, rows: list[dict], unjoined: bool = False,
                     ) -> list[NormalizedTimelineEvent]:
        """The events of rows a call returned that stand for themselves (no
        table record behind them): those that state an event id and a time."""
        entry = self.calls().get(cid) or {}
        cmd = str(entry.get("cmd") or "")
        ctx = MapContext(original_tool=cmd[5:] if cmd.startswith("<py>:") else str(entry.get("mcp_tool") or ""),
                         call_id=str(cid),
                         evidence_reference=str(entry.get("evidence_ref") or ""))
        out: list[NormalizedTimelineEvent] = []
        for rec in read_inline_rows(rows, artifact_path=table):
            events = map_record(rec, ctx, self.cfg)
            for ev in events if isinstance(events, list) else [events] if events else []:
                ev.facts = {**(ev.facts or {}), "calls": [cid], **({"shown": table} if table else {}),
                            **({"unjoined": True} if unjoined else {})}
                out.append(ev)
        return out

    # -- one table ------------------------------------------------------

    def read(self, name: str, path: str, share: int, host: str, pins: dict[tuple, dict],
             pins_only: bool = False) -> dict[str, Any] | None:
        """Read one table whole. Returns its record (rows read, the events
        kept under ``share`` best first, those of pinned rows, the returned
        rows that are no record of it, the events the share left out, the
        held spans, the moments each host was ranked by, the fault a read
        that failed part way ended on), or None when the file cannot be
        read as a table. A pin whose row the table does not reach, or whose
        sheet no reader binds, is no record of it.

        A table has millions of rows and a store a few thousand events, so
        a row costs as little as can be until it is kept: the reader's own
        test of whether it can give an event and the times its events will
        carry (both bound once to the sheet's columns), per time its lane
        and distance, one comparison with what its lane gave up (_Keeper).
        Only the rows held at the end are mapped, once; their events are
        then kept by the same order at their own times, from the stream's
        marks (the module's words). With ``pins_only`` the table is read
        only as far as the last pinned row, and only those rows are
        joined: its other events are the ones the store holds. Every
        admitted row also updates its group's first time and count
        (``firsts``), kept or not."""
        from tools.tabular import _iter_rows
        self.reads += 1
        ctx = MapContext(original_tool="timeline_seed", host=host)
        timed, untimed = _Keeper(share), _Keeper(share)
        firsts: dict[tuple[Any, str], list] = {}
        groupers: dict[Any, Any] = {}
        pinned: list[NormalizedTimelineEvent] = []
        shown_only: list[tuple[int, dict]] = []
        pending = set(pins)
        rows_read = in_sheet = refused = 0
        reader = wanted = group_of = times_of = None
        bound_any = False
        sheet_now: Any = object()
        host_cols: list[str] = []
        readers: dict[Any, Any] = {}
        anchors: dict[str, list[float]] = {}         # lane host -> the moments it is ranked by
        extent: dict[str, list[float]] = {}          # lane host -> its first and last event time
        fault = ""
        try:
            mtime = os.stat(path).st_mtime_ns // 10 ** 9
        except OSError:
            mtime = 0

        def anchor(lane_host: str) -> list[float]:
            if lane_host not in anchors:
                # No time in the case: the file's own, so nearest is newest
                # and a row dated far after the file comes last.
                anchors[lane_host] = self.moments_of(lane_host) or [float(mtime)]
            return anchors[lane_host]

        def stretch(lane_host: str, t: float) -> None:
            have = extent.get(lane_host)
            if have is None:
                extent[lane_host] = [t, t]
            elif t < have[0]:
                have[0] = t
            elif t > have[1]:
                have[1] = t

        def events_of(reader, sheet, place: int, row: dict) -> list[NormalizedTimelineEvent]:
            rec = reader.record(row, place, name)
            events = map_record(rec, ctx, self.cfg) if rec is not None else None
            events = events if isinstance(events, list) else [events] if events else []
            for ev in events:
                ev.facts = {**(ev.facts or {}), "table": name, "row": place, "group": groupers[sheet](row),
                            **({"sheet": str(sheet)} if sheet not in (None, "", "-") else {}),
                            **({"bulk": True} if reader.kind in ("mft", "usn")
                               or ev.event_type in self.cfg.collapse_bulk_event_types else {})}
            return events

        try:
            for place, (sheet, row) in enumerate(_iter_rows(path, None), 1):
                rows_read = place
                if sheet != sheet_now:
                    sheet_now, in_sheet = sheet, 0
                    reader = readers[sheet] = reader_for_path(path, {str(k).lstrip("﻿") for k in row})
                    bound_any = bound_any or reader is not None
                    if reader is not None:
                        wanted = reader.wanted(row, self.cfg)
                        times_of = reader.moments(row, self.cfg)
                        host_cols = _present(row, _HOST_COLS)
                        group_of = groupers[sheet] = source_grouper(row, reader.kind)
                in_sheet += 1
                is_pinned = False
                if pending:
                    # The calls that returned this row: by its number in
                    # the file, and by its number in its sheet.
                    shown_by: list[int] = []
                    for key in (("g", "", place), ("s", str(sheet), in_sheet)):
                        if key not in pending:
                            continue
                        pending.discard(key)
                        pin = pins[key]
                        if reader is not None and _joins(row, pin["row"]):
                            shown_by.extend(pin["calls"])
                        else:
                            shown_only.extend((cid, pin["row"]) for cid in pin["calls"])
                    if shown_by:
                        for ev in events_of(reader, sheet, place, row):
                            ev.facts.update(pinned=True, calls=sorted(set(shown_by)))
                            pinned.append(ev)
                        is_pinned = True
                if pins_only:
                    if not pending:
                        break
                    continue
                if reader is None:
                    continue
                stamps = times_of(row) if wanted(row) else []
                if not stamps:
                    refused += 0 if is_pinned else 1     # no event: refused, or no time stated
                    continue
                named = next((v for v in (row.get(c) for c in host_cols) if v), "") if host_cols else ""
                lane_host = str(named).strip() or host
                group = group_of(row)
                times = [_secs(t) for t in stamps]
                first = min((t for t in times if t is not None), default=None)
                seen = firsts.get((named, group))
                if seen is None:
                    firsts[(named, group)] = [first, 1]
                else:
                    seen[1] += 1
                    if first is not None and (seen[0] is None or first < seen[0]):
                        seen[0] = first
                if is_pinned:
                    continue                             # kept beside the bound
                moments = anchor(lane_host)
                crc = None
                for idx, t in enumerate(times):
                    if t is None:
                        crc = _crc(row) if crc is None else crc
                        untimed.offer((lane_host, group, None), (0.0, 0.0, crc, place, idx),
                                      (place, idx, sheet, row, len(times), lane_host, group, crc))
                        continue
                    stretch(lane_host, t)
                    m = _nearest(moments, t)
                    d = t - m if t >= m else m - t
                    lane = (lane_host, group, m)
                    mark = timed.marks.get((lane_host, m))
                    if mark is not None and (d, t) > mark[:2]:
                        least = timed.mins.get((lane_host, group))
                        if least is not None and (d, t) > least[:2]:
                            # Farther than what its moment gave up, and not its group's nearest.
                            timed.seen[lane_host] = timed.seen.get(lane_host, 0) + 1
                            timed.left += 1
                            continue
                    crc = _crc(row) if crc is None else crc
                    timed.offer(lane, (d, t, crc, place, idx),
                                (place, idx, sheet, row, len(times), lane_host, group, crc))
        except Exception as exc:  # noqa: BLE001 - not readable as a table (from here on)
            if not rows_read:
                return None
            fault = f"row {rows_read + 1} ({type(exc).__name__})"
        for key in pending:
            shown_only.extend((cid, pins[key]["row"]) for cid in pins[key]["calls"])
        # The rows held, mapped once; each event then takes its place at its
        # own time by the same order, from the marks the stream left: an
        # event the stream gave up stays out, a held row's event the mapper
        # does not give leaves its place empty.
        rows: dict[int, list] = {}
        for _key, _lane, item in timed.held() + untimed.held():
            have = rows.get(item[0])
            if have is None:
                rows[item[0]] = [item, {item[1]}]
            else:
                have[1].add(item[1])
        timed_ev = _Keeper(share, timed.marks, timed.mins, timed.seen)
        untimed_ev = _Keeper(share, untimed.marks, untimed.mins, untimed.seen)
        unmapped = 0
        for place, ((_p, _i, sheet, row, predicted, lane_host, group, crc), held_at) in rows.items():
            given = set()
            for idx, ev in enumerate(events_of(readers[sheet], sheet, place, row)):
                if idx < predicted and idx not in held_at:
                    continue                             # given up in the stream, counted there
                given.add(idx)
                ev.facts["tie"] = [crc, idx, lane_host]
                t = _secs(ev.timestamp)
                if t is None:
                    untimed_ev.offer((lane_host, group, None), (0.0, 0.0, crc, place, idx), ev, idx >= predicted)
                    continue
                stretch(lane_host, t)
                m = _nearest(anchor(lane_host), t)
                timed_ev.offer((lane_host, group, m), (abs(t - m), t, crc, place, idx), ev, idx >= predicted)
            unmapped += len(held_at - given)
        # The tie's last place says whether the event is its group's nearest
        # (the kinds' part), so a trim ranks it in the part the read did.
        kept, rest = [], []
        for out, keeper in ((kept, timed_ev), (rest, untimed_ev)):
            for key, lane, ev in keeper.held():
                ev.facts["tie"].append(int(keeper.mins.get(lane[:2]) == key))
                out.append(ev)
        room = max(0, share - len(kept))
        left = timed.left + untimed.left + timed_ev.left + untimed_ev.left + max(0, len(rest) - room)
        kept += rest[:room]
        lost = dict(timed.gone)
        for at, d in timed_ev.gone.items():
            lost[at] = min(lost.get(at, math.inf), d)
        by_host: dict[str, dict[str, list]] = {}
        for (named, group), (first, count) in firsts.items():
            have = by_host.setdefault(str(named).strip() or host, {}).setdefault(group, [first, 0])
            have[0] = first if have[0] is None else have[0] if first is None else min(first, have[0])
            have[1] += count
        # The moments of every host a ranked row named (cut rows too), as
        # moments_of gave them: a move of any of them can change the selection.
        return {"read": rows_read, "kept": kept, "pinned": pinned, "shown_only": shown_only,
                "left_out": left, "spans": _spans(lost, anchors, extent), "firsts": by_host,
                "refused": refused, "unmapped": unmapped, "bound": bound_any or not rows_read,
                "ranked": bool(self.moments_of("")), "fault": fault, "anchors": anchors, "mtime": mtime}

    # -- the pass -------------------------------------------------------

    def run(self) -> dict[str, Any]:
        state = self.load_state()
        full = not state
        old_tables: dict[str, dict] = dict(state.get("tables") or {})
        listed = self.tables(state)
        bound = max(0, int(self.cfg.max_store_events))
        status: dict[str, tuple[str, str]] = {}

        def version_of(path: str) -> list[int] | None:
            try:
                st = os.stat(path)
                return [st.st_size, st.st_mtime_ns]
            except OSError:
                return None

        def status_of(name: str) -> tuple[str, str]:
            if name not in status:
                old = old_tables.get(name) or {}
                if old and old.get("version") == version_of(listed[name]):
                    # Classed when this content was first seen.
                    status[name] = (old["status"] if old.get("status") in ("own", "spill") else "",
                                    str(old.get("host") or ""))
                else:
                    status[name] = self.origin(name, listed[name], listed)
            return status[name]

        # What the trace's new calls returned: rows of a listed table are
        # pins on its records, any other mapping rows stand for themselves.
        through = int(state.get("calls_through") or 0)
        new_pins: dict[str, dict[tuple, dict]] = {}
        loose: list[NormalizedTimelineEvent] = []
        for cid in sorted(c for c in self.calls() if c > through):
            table, by_sheet, rows = self.returned(cid)
            if not rows or (table in listed and status_of(table)[0]):
                continue                                 # a call over an own table or a spill adds nothing
            free: list[dict] = []
            for row in rows:
                key = _pin_key(row, by_sheet) if table in listed else None
                if key is None:
                    free.append(row)
                else:
                    new_pins.setdefault(table, {}).setdefault(key, {"row": row, "calls": []})["calls"].append(cid)
            if free and not self.produced(cid, listed):
                loose.extend(self.shown_events(cid, table, free))
        through = max([through, *self.calls()])

        # Which tables must be opened.
        records: dict[str, dict] = {}
        for name, path in listed.items():
            old = None if full else old_tables.get(name)
            why, host = status_of(name)
            version = version_of(path)
            rec = {"path": path, "host": host, "version": version, "old": old, "status": why}
            if why:
                rec["mode"] = "skip"
            elif version is None:
                rec["mode"], rec["status"] = ("keep", "kept, source unreadable") if old else ("skip", "unreadable")
            elif old is None or old.get("version") != version or old.get("status") in ("own", "spill", "unreadable"):
                rec["mode"] = "read"
            elif old.get("left_out") and any((self.moments_of(h) or [float(version[1] // 10 ** 9)]) != v
                                             for h, v in (old.get("anchors") or {}).items()):
                rec["mode"] = "read"                     # the moments its events were ranked by moved
            elif set(new_pins.get(name) or {}) - {tuple(k) for k in old.get("pins") or []}:
                rec["mode"] = "pins"                     # a call returned rows of it not joined yet
            else:
                rec["mode"] = "held"
            records[name] = rec
        # Tables the record holds and the list no longer does: a table that
        # cannot be found keeps its events up to its share (the evidence may
        # be unmounted, the case copied without it).
        for name, old in ({} if full else old_tables).items():
            if name not in records and (old.get("held") or old.get("pinned")):
                records[name] = {"path": old.get("path") or "", "host": old.get("host") or "", "version": None,
                                 "old": old, "status": "kept, source unreadable", "mode": "keep"}

        def want(t: dict) -> int:
            return int(t.get("held") or 0) + int(t.get("left_out") or 0)

        def share_of(t: dict) -> int:
            return int(t["share"] if "share" in t else t.get("held") or 0)

        # Each share as the wants known make it (_level): a table holding
        # more must be trimmed, a cut readable table selected under less
        # must be read again.
        live = [r for r in records.values() if r["mode"] != "skip"]
        level = _level([want(r["old"] or {}) for r in live], bound)
        settled = all(int(o.get("held") or 0) <= min(want(o), level) and not (
            o.get("left_out") and r["mode"] == "held" and min(want(o), level) > share_of(o))
            for r in live for o in [r["old"] or {}])
        same_store = not full and not loose and settled and bound == state.get("bound") \
            and set(records) == set(old_tables) \
            and all(r["mode"] == "held" or (r["mode"] in ("skip", "keep")
                                            and (r["old"] or {}).get("status") == r["status"])
                    for r in records.values())
        if same_store:
            # Nothing the store rests on moved: each table's share is what
            # it was. Only what the trace was read through is noted.
            if through != state.get("calls_through") or self.named_through != state.get("named_through"):
                self.state_path.write_text(json.dumps({**state, "calls_through": through, "named": self.named,
                                                       "named_through": self.named_through}, indent=1, default=str),
                                           encoding="utf-8")
            return {"analysis_csv_events": 0, "tables_read": 0, "changed": False}

        held: dict[str, list[NormalizedTimelineEvent]] = {}
        kept_pins: dict[str, list[NormalizedTimelineEvent]] = {}
        old_loose: list[NormalizedTimelineEvent] = []
        for ev in ([] if full else self.builder.all_events()):
            facts = ev.facts or {}
            if not facts.get("table"):
                old_loose.append(ev)
            elif facts.get("pinned"):
                kept_pins.setdefault(str(facts["table"]), []).append(ev)
            else:
                held.setdefault(str(facts["table"]), []).append(ev)

        new_state: dict[str, dict] = {}
        chosen: dict[str, list[NormalizedTimelineEvent]] = {}     # a table's events under the bound
        beside: dict[str, list[NormalizedTimelineEvent]] = {}     # its pinned events, beside the bound
        unjoined: dict[str, list[NormalizedTimelineEvent]] = {}   # rows calls returned that are no record of it
        pins_of: dict[str, tuple[dict, bool]] = {}
        reread: set[str] = set()

        def read_whole(name: str, share: int) -> bool:
            """Read table ``name`` under ``share`` with every row a call
            returned of it; False when it cannot be read."""
            rec = records[name]
            old = rec["old"] or {}
            if name not in pins_of:
                pins = dict(new_pins.get(name) or {})
                lost = False
                for key in (tuple(k) for k in old.get("pins") or []):
                    # A row an earlier call returned: its cells are in
                    # that call's saved result.
                    again = self.returned_row(old, key)
                    if again is None:
                        lost = True
                        continue
                    pins.setdefault(key, {"row": again["row"], "calls": []})["calls"] = sorted(
                        {*pins[key]["calls"], *again["calls"]})
                pins_of[name] = (pins, lost)
            pins, lost = pins_of[name]
            result = self.read(name, rec["path"], share, rec["host"], pins)
            if result is None:
                return False
            if lost:
                # The trace that returned some of its rows is gone: the
                # events those rows gave stay as they were.
                result["pinned"] = _with_kept(result["pinned"], kept_pins.get(name, []))
            reread.add(name)
            unjoined[name] = [ev for cid, row in result["shown_only"]
                              for ev in self.shown_events(cid, name, [row], unjoined=True)]
            chosen[name], beside[name] = result["kept"], result["pinned"]
            base = ("not ingested" if not result["bound"] else
                    "read" if result["ranked"] or not result["kept"] else "no finding time")
            fault = result["fault"]
            new_state[name] = {
                "path": rec["path"], "host": rec["host"], "version": rec["version"],
                "read": result["read"], "held": len(result["kept"]), "pinned": len(result["pinned"]),
                "shown_only": len(result["shown_only"]), "left_out": result["left_out"],
                "spans": result["spans"], "anchors": result["anchors"], "mtime": result["mtime"], "share": share,
                "firsts": result["firsts"], "refused": result["refused"], "unmapped": result["unmapped"],
                "pins": sorted(list(k) for k in pins),
                "pin_calls": sorted({c for p in pins.values() for c in p["calls"]}), "fault": fault,
                "status": base if not fault else f"read in part at {fault}" if base == "read"
                else f"{base}; read in part at {fault}"}
            return True

        def unreadable(name: str) -> None:
            rec = records[name]
            rec["mode"], rec["status"] = ("keep", "kept, source unreadable") if rec["old"] else ("skip", "unreadable")

        # The first shares, while the tables to read want what nobody
        # knows: in ascending order of what they want, each given an equal
        # part of what is left. A table held whole wants what it holds; a
        # table the bound cut, or one not read yet, comes last, by file
        # size. A held table is not trimmed here: the shares the reads make
        # known decide that below.
        def wants(name: str) -> tuple[int, int, str]:
            rec = records[name]
            whole = rec["mode"] != "read" and not (rec["old"] or {}).get("left_out")
            return (0, len(held.get(name, [])), name) if whole else (1, (rec["version"] or [0])[0], name)

        order = sorted((n for n, r in records.items() if r["mode"] != "skip"), key=wants)
        used, remaining = 0, len(order)
        for name in order:
            rec = records[name]
            old = rec["old"] or {}
            share = (bound - used) // max(1, remaining)
            remaining -= 1
            if rec["mode"] == "read":
                if read_whole(name, share):
                    used += len(chosen[name])
                    continue
                unreadable(name)
                if rec["mode"] == "skip":
                    continue
            have = held.get(name, [])
            pinned_before = kept_pins.get(name, [])
            entry = {**old, "status": rec["status"] or old.get("status") or "read"}
            if rec["mode"] == "pins":
                # Only the rows calls returned since are joined: the table
                # is read as far as the last of them.
                known = {tuple(k) for k in old.get("pins") or []}
                fresh_pins = {k: v for k, v in (new_pins.get(name) or {}).items() if k not in known}
                result = self.read(name, rec["path"], 0, rec["host"], fresh_pins, pins_only=True)
                if result is None:
                    rec["mode"], rec["status"] = "keep", "kept, source unreadable"
                    entry["status"] = rec["status"]
                else:
                    now = {ev.store_key() for ev in result["pinned"]}
                    have = [ev for ev in have if ev.store_key() not in now]
                    pinned_before = _with_kept(result["pinned"], pinned_before)
                    unjoined[name] = [ev for cid, row in result["shown_only"]
                                      for ev in self.shown_events(cid, name, [row], unjoined=True)]
                    entry.update(held=len(have), pinned=len(pinned_before),
                                 shown_only=int(old.get("shown_only") or 0) + len(result["shown_only"]),
                                 pins=sorted(list(k) for k in known | set(fresh_pins)),
                                 pin_calls=sorted({*(old.get("pin_calls") or []),
                                                   *(c for p in fresh_pins.values() for c in p["calls"])}))
            chosen[name], beside[name] = have, pinned_before
            new_state[name] = entry
            used += min(len(have), share)

        # The shares the wants now known make: a table that holds more is
        # trimmed by the order a read keeps its events in (no file is
        # opened); a cut table selected under a smaller share is read
        # again, in this pass, under its share.
        order = [n for n in order if n in new_state]
        level = _level([want(new_state[n]) for n in order], bound)
        for name in order:
            t, rec = new_state[name], records[name]
            share = min(want(t), level)
            have = chosen[name]
            if len(have) > share:
                chosen[name], t["spans"] = self.trim(have, share, t, rec["host"])
                t.update(held=len(chosen[name]), share=share,
                         left_out=int(t.get("left_out") or 0) + len(have) - len(chosen[name]))
            elif t.get("left_out") and rec["mode"] != "keep" and share > share_of(t):
                if not read_whole(name, share):
                    t["status"] = "kept, source unreadable"
        for name, rec in records.items():
            if name not in new_state:
                new_state[name] = {"path": rec["path"], "host": rec["host"], "version": rec["version"], "read": 0,
                                   "held": 0, "pinned": 0, "shown_only": 0, "left_out": 0, "spans": {},
                                   "anchors": {}, "pins": [], "pin_calls": [], "share": 0, "fault": "",
                                   "status": rec["status"] or "unreadable"}
        out = [ev for name in order for ev in chosen[name] + beside[name]]
        loose.extend(ev for evs in unjoined.values() for ev in evs)

        # Rows that stand for themselves are kept from pass to pass (the
        # trace they came from may be gone), except a returned row that was
        # no record of a table read again now: that read decided it anew.
        seen = {ev.store_key() for ev in out}
        for ev in [e for e in old_loose if not ((e.facts or {}).get("unjoined")
                                                 and (e.facts or {}).get("shown") in reread)] + loose:
            key = ev.store_key()
            if key not in seen:
                seen.add(key)
                out.append(ev)

        self.builder.write(out)
        self.state_path.write_text(json.dumps({
            "format": FORMAT, "bound": bound, "calls_through": through, "named": self.named,
            "named_through": self.named_through, "tables": new_state}, indent=1, default=str), encoding="utf-8")
        self.write_coverage(new_state)
        return {"analysis_csv_events": sum(1 for e in out if (e.facts or {}).get("table")),
                "shown_events": sum(1 for e in out if not (e.facts or {}).get("table")),
                "tables_read": self.reads, "changed": True}

    def trim(self, events: list[NormalizedTimelineEvent], share: int, t: dict[str, Any],
             host: str) -> tuple[list[NormalizedTimelineEvent], dict[str, list]]:
        """The first ``share`` of a table's held events by the order a read
        keeps them in (no file is opened), under today's moments of their
        hosts, or the file's time the table was read by when the case
        states none; with its held spans cut by what the trim gave up.
        Each group's nearest is the one the read ranked so (the tie's last
        place) while the table's moments stand and it left events out; else
        the nearest it holds: a whole table holds every event, and a kept
        table no read can reach knows no nearer one under moved moments."""
        anchors: dict[str, list[float]] = {}
        parts: tuple[list, list] = ([], [])             # timed, untimed
        named: tuple[dict, dict] = ({}, {})
        for e in events:
            facts = e.facts = e.facts or {}
            tie = facts.get("tie") or [0, 0, e.host or host]
            crc, idx, lane_host = tie[:3]
            key_tail = (crc, int(facts.get("row") or 0), idx)
            moment = _secs(e.timestamp)
            if moment is None:
                item, part = ((0.0, 0.0, *key_tail), (lane_host, facts.get("group"), None), e), 1
            else:
                if lane_host not in anchors:
                    anchors[lane_host] = self.moments_of(lane_host) or [float(t.get("mtime") or 0)]
                m = _nearest(anchors[lane_host], moment)
                item, part = ((abs(moment - m), moment, *key_tail), (lane_host, facts.get("group"), m), e), 0
            parts[part].append(item)
            if len(tie) > 3 and tie[3]:
                named[part][item[1][:2]] = item[0]
        ranked_by = t.get("anchors") or {}
        own = not t.get("left_out") or any(ranked_by.get(h) != v for h, v in anchors.items())
        mins = [_least(parts[0]) if own else named[0],             # an untimed key ignores the moments
                _least(parts[1]) if not t.get("left_out") else named[1]]
        ranked = [(it, mins[0]) for it in _ordered(parts[0], mins[0])] + \
            [(it, mins[1]) for it in _ordered(parts[1], mins[1])]
        lost: dict[tuple, float] = {}
        for (key, lane, _e), _m in ranked[share:]:
            if lane[2] is not None:
                lost[(lane[0], lane[2])] = min(lost.get((lane[0], lane[2]), math.inf), key[0])
        kept = []
        for (key, lane, e), least in ranked[:share]:
            e.facts["tie"] = [*(e.facts.get("tie") or [0, 0, e.host or host])[:3], int(least.get(lane[:2]) == key)]
            kept.append(e)
        old = t.get("spans") or {}
        cut = _spans(lost, anchors, {h: [-math.inf, math.inf] for h in old})
        return kept, _cut_spans(old, cut)

    def write_coverage(self, tables: dict[str, dict]) -> None:
        lines = ["\t".join(COVERAGE_COLUMNS)]
        for name in sorted(tables):
            t = tables[name]
            lines.append("\t".join(str(v).replace("\t", " ") for v in (
                name, t.get("host") or "", t.get("read") or 0, t.get("held") or 0, t.get("left_out") or 0,
                span_text(t.get("spans") or {}), t.get("pinned") or 0, t.get("shown_only") or 0, t.get("status") or "",
                t.get("refused") or 0, t.get("unmapped") or 0)))
        path = self.builder.coverage_path
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tsv.tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, path)


def seed_case_timeline(case_dir: str | Path, builder: TimelineBuilder | None = None) -> dict:
    """Bring the case's timeline store up to date (see the module's words).
    One seed at a time per case: a lock file spans the read of the old
    store and the write of the new one, so two processes assembling a
    report (the server and the report command) leave one seed's store."""
    root = Path(case_dir).resolve()
    builder = builder or TimelineBuilder.for_case(root)
    builder.build_dir.mkdir(parents=True, exist_ok=True)
    with open(builder.build_dir / _LOCK, "w", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            info = _Seed(root, builder).run()
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    return {"claims_seeded": 0, **info}


def coverage_totals(case_dir: str | Path) -> dict[str, Any]:
    """What the store's record says in sum, for the report's note: tables,
    events held, events the bound left out and in how many tables, tables
    ranked by their file's own time (the case states no finding time),
    tables no reader binds, tables not readable, tables read only in
    part."""
    try:
        tables = json.loads((Path(case_dir) / "reports" / ".timeline_build" / _STATE).read_text(
            encoding="utf-8")).get("tables") or {}
    except (OSError, ValueError, AttributeError):
        tables = {}

    def count(*names: str) -> int:
        return sum(1 for t in tables.values() if str(t.get("status") or "").split(";")[0] in names)

    return {"tables": len(tables), "held": sum(int(t.get("held") or 0) for t in tables.values()),
            "left_out": sum(int(t.get("left_out") or 0) for t in tables.values()),
            "cut_tables": sum(1 for t in tables.values() if t.get("left_out")),
            "no_finding_time": count("no finding time"), "not_ingested": count("not ingested"),
            "unreadable": count("kept, source unreadable", "unreadable"),
            "partial": sum(1 for t in tables.values() if t.get("fault"))}

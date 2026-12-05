"""Readers — parse forensic artifacts into structured EvidenceRecord rows.

Readers never perform reasoning or timeline classification beyond field extraction.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from plugins.timeline_builder.models import EvidenceRecord

# A time cell in the ISO form with no zone, to the second (any fraction):
# its moment is its text, so _Reader.moments reads it without a parser.
_PLAIN_ISO = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?")

# Once a reader has accepted a file, _pick_time reads a row's moment through
# the program's one time-column list (core.table_rows.TIME_COLUMNS), a Plaso
# date-and-time pair included. Which files a reader accepts stays on the
# reader's own column names below: the shared list names any date or time
# column, and a list the analyst wrote (an indicator list with a date
# column, notes with a time) must not enter the timeline as events.
from core.table_rows import TIME_COLUMNS, record_moment  # noqa: E402

# EvtxECmd / SIEM / session-broker / common tabular column aliases.
_TS_COLS = (
    "TimeCreated", "Timestamp", "timestamp", "timecreated",
    "startDateTime", "deviceDateTime", "StartDate", "CreatedDate",
    "startTime", "StartTime", "Time", "time",
)
_EID_COLS = (
    # Prefer real Windows EIDs over QRadar placeholders (deviceEventId is often 0).
    "qidEventId", "EventIDCode", "EventId", "Event ID", "EventID", "event_id",
    "deviceEventId",
)
_HOST_COLS = (
    "Computer", "computer", "Hostname", "host",
    "logSourceIdentifier", "deviceName", "identityHostname",
    "MachineName", "ClientName",
)
from core.table_rows import account_cell  # noqa: E402 - the one reader of a row's account
_CHANNEL_COLS = ("Channel", "channel", "Provider", "eventName", "categoryDescription")
_SOURCE_COLS = ("SourceFile", "source_file", "Source", "logSourceIdentifier")
# Timestamps without Event IDs (remote sessions, DHCP summaries, etc.)
_GENERIC_TS_COLS = (
    "StartDate", "CreatedDate", "startDateTime", "deviceDateTime",
    "TimeCreated", "Timestamp", "timestamp", "StartTime", "startTime",
)
_DESC_COLS = (
    "eventDescription", "eventName", "categoryDescription", "DesktopGroupName",
    "ClientPlatform", "ClientAddress", "IPAddress", "offenseName",
)


def _pick(row: dict, names: tuple[str, ...]) -> str:
    # Normalize BOM / case so Excel and API exports still match.
    cleaned = {
        (k.lstrip("\ufeff") if isinstance(k, str) else k): v
        for k, v in row.items()
    }
    for n in names:
        if n in cleaned and cleaned[n] not in (None, ""):
            return str(cleaned[n]).strip()
    lower = {
        (k.lower() if isinstance(k, str) else k): v for k, v in cleaned.items()
    }
    for n in names:
        v = lower.get(n.lower())
        if v not in (None, ""):
            return str(v).strip()
    return ""


def _pick_eid(row: dict) -> str:
    """Pick a Windows Event ID, skipping QRadar placeholder zeros."""
    for n in _EID_COLS:
        v = _pick(row, (n,))
        if v and v not in ("0", "0.0", "-1"):
            return v
    return ""


def _normalize_ts(raw: str) -> str:
    if not raw:
        return ""
    return raw.replace("T", " ").split(".")[0].strip()


def _fields_have(fields: set[str], names: tuple[str, ...]) -> bool:
    lower = {f.lower() for f in fields if isinstance(f, str)}
    return any(n in fields or n.lower() in lower for n in names)


def _pick_time(row: dict) -> str:
    """The row's moment as "YYYY-MM-DD HH:MM:SS" through the shared time
    columns, else the first time column's cell as written (for the
    normaliser to read), else ""."""
    moment = record_moment(row)
    if moment:
        return moment
    return _pick({k.lstrip("\ufeff") if isinstance(k, str) else k: v for k, v in row.items()}, TIME_COLUMNS)


def _present(row: dict, names: tuple[str, ...]) -> list[str]:
    """The row's own columns that ``names`` name, in the order of
    ``names`` (the order _pick tries them in), a byte-order mark and case
    aside."""
    by = {str(k).lstrip("\ufeff").lower(): k for k in row}
    return list(dict.fromkeys(by[n.lower()] for n in names if n.lower() in by))


def table_fields(path: str | Path) -> set[str]:
    """The column names of a table's first sheet, read as the table tools
    read it (tools.tabular._iter_rows: encoding, delimiter and a directive
    header found the same way), so a reader accepts the file the tools
    would hand it. Empty for a file that is no table or cannot be opened."""
    from tools.tabular import _iter_rows
    try:
        rows = _iter_rows(str(path), None)
        first = next(rows, None)
        rows.close()
    except Exception:  # noqa: BLE001 - not a table: no reader accepts it
        return set()
    return {str(k).lstrip("﻿") for k in first[1]} if first else set()


def source_grouper(row: dict, kind: str):
    """A function, bound once to a sheet's own column names, that gives a
    row's source group as ``<source>|<group>``: what kind of record it is
    among its table's records. An event table groups by channel (or
    provider) and event id, the channel being the source; a file-system
    table (file table, change journal) by the file's extension; any other
    table is one group. A group whose source part is empty belongs to its
    table. The seed keeps each group's nearest event in a part of its own
    and records when each first shows; no group is named anywhere: they
    are whatever the table holds."""
    if kind == "windows_event":
        eid_cols = _present(row, _EID_COLS)
        channel_cols = _present(row, _CHANNEL_COLS)

        def event_group(r: dict) -> str:
            eid = next((v for v in (str(r.get(c) or "").strip() for c in eid_cols)
                        if v and v not in ("0", "0.0", "-1")), "")
            channel = next((v for v in (str(r.get(c) or "").strip() for c in channel_cols) if v), "")
            return f"{channel}|{eid}"
        return event_group
    if kind in ("mft", "usn"):
        def file_group(r: dict) -> str:
            ext = str(r.get("Extension") or "").strip().lower()
            return "|" + (ext if ext.startswith(".") or not ext else f".{ext}")
        return file_group
    return lambda _r: "|"


def source_group(row: dict, kind: str) -> str:
    """One row's source group (source_grouper, unbound)."""
    return source_grouper(row, kind)(row)


class _Reader:
    """One kind of table. ``matches`` says whether a file is that kind, by
    its name and its column names (``fields``: the names the caller already
    read; without them the file's own header is read, and only a .csv or
    .tsv file is looked at). ``record`` turns one row, a mapping of column
    name to cell, at its place in the file into an EvidenceRecord, or None
    for a row that states no event. ``time_fields`` names the columns an
    event's time can come from, once per table. No reader opens a file to
    read rows: ``read_rows`` walks the table tools' row iterator, so a
    row's place is the number those tools give it (``_row``)."""
    kind = "windows_event"

    @classmethod
    def matches(cls, path: str | Path, fields: set[str] | None = None) -> bool:
        raise NotImplementedError

    @classmethod
    def record(cls, row: dict, place: int, path: str) -> EvidenceRecord | None:
        raise NotImplementedError

    @classmethod
    def time_fields(cls, row: dict, config=None) -> list[str]:
        """The shared time columns of the row's own header (the columns
        record_moment reads)."""
        from core.table_rows import cell, time_column_names
        headers = [str(k) for k in row]
        return time_column_names(headers, [[cell(v) for v in row.values()]])

    @classmethod
    def wanted(cls, row: dict, config=None):
        """A test, bound once to a sheet's own column names, that says of
        a row whether it can give an event at all: what the mapper drops
        whatever else the row holds (an event id outside the included
        types, a file of no listed extension). The seed runs it on every
        row of a table of millions before it ranks the row, so it reads
        cells by the names found here and builds nothing. It may let
        through a row the mapper then drops, never the reverse: the mapper
        decides. Every row by default."""
        return lambda _row: True

    @classmethod
    def moments(cls, row: dict, config=None):
        """A function, bound once to a sheet's own column names like
        ``wanted``, that gives the times a row's events will carry, written
        as the mapper writes them (the events' ``timestamp``) and in the
        order of its events; [] for a row that states no time. The seed
        ranks every row of a table by them and maps only the rows it keeps,
        so they follow the mapper and the case's config, and a test per
        reader holds them equal to the mapper's. By default the row's one
        moment as ``record`` reads it: the columns the header decides are
        found once (core.table_rows.time_column_names without a sample),
        any other row takes _pick_time's own path. A cell of the ISO form
        with no zone is read off its text: parsed or not, the mapper writes
        its first nineteen characters, the T a blank."""
        from core.table_rows import row_moment, time_column_names
        fixed = time_column_names([str(k) for k in row])
        one = fixed[0] if len(fixed) == 1 else None

        def times(r: dict) -> list[str]:
            if one is not None:
                cell = r.get(one)
                if type(cell) is str and _PLAIN_ISO.fullmatch(cell):
                    return [f"{cell[:10]} {cell[11:19]}"]
            ts = _normalize_ts((row_moment(r, fixed) if fixed else "") or _pick_time(r))
            return [ts] if ts else []
        return times

    @classmethod
    def _mapped(cls, config=None):
        """``moments`` read off the mapper itself: for a kind whose tables
        are small (prefetch, registry) or whose events a case's type list
        filters by what the row holds."""
        from plugins.timeline_builder.config import TimelineConfig
        from plugins.timeline_builder.mapper.forensic import MapContext, map_record
        cfg, ctx = config or TimelineConfig(), MapContext(original_tool="timeline_seed")

        def times(r: dict) -> list[str]:
            rec = cls.record(r, 0, "")
            events = map_record(rec, ctx, cfg) if rec is not None else None
            return [e.timestamp for e in (events if isinstance(events, list) else [events] if events else [])]
        return times

    @classmethod
    def read_rows(cls, path: str | Path) -> Iterator[EvidenceRecord]:
        from tools.tabular import _iter_rows
        for place, (_sheet, row) in enumerate(_iter_rows(str(path), None), 1):
            rec = cls.record(row, place, str(path))
            if rec is not None:
                yield rec


def _named(path: str | Path, suffixes: tuple[str, ...] = (".csv",)) -> str:
    """The path lower-cased when its suffix is one a reader looks at, else ""."""
    p = str(path).lower()
    return p if p.endswith(suffixes) else ""


class EvtxCsvReader(_Reader):
    """Windows event log CSV (EvtxECmd, similar exports)."""

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        p = _named(path)
        if not p or "mft" in p or "prefetch" in p or "registry" in p:
            return False
        return any(x in p for x in ("evtx", "event", "security", "sysmon", "all-evtx"))

    @classmethod
    def record(cls, row, place, path):
        eid = _pick_eid(row)
        ts = _normalize_ts(_pick_time(row))
        if not ts or not eid:
            return None
        return EvidenceRecord(
            timestamp=ts, host=_pick(row, _HOST_COLS), user=account_cell(row), event_id=eid,
            channel=_pick(row, _CHANNEL_COLS), artifact_path=path, source_file=_pick(row, _SOURCE_COLS),
            fields=dict(row), line_number=place)

    @classmethod
    def wanted(cls, row, config=None):
        """An event row the mapper admits: a whole-number event id that
        the case's lists (when it names any) let through. The type comes
        from the mapper's own lookup (event_type_for), the verdict is kept
        per (id, Sysmon or not)."""
        from plugins.timeline_builder.mapper.forensic import event_type_for
        eid_cols = _present(row, _EID_COLS)
        channel_cols = _present(row, _CHANNEL_COLS)
        verdicts: dict[tuple[str, bool], bool] = {}

        def test(r: dict) -> bool:
            eid = next((v for v in (str(r.get(c) or "").strip() for c in eid_cols)
                        if v and v not in ("0", "0.0", "-1")), "")
            channel = next((v for v in (str(r.get(c) or "") for c in channel_cols) if v), "")
            key = (eid, "sysmon" in channel.lower())
            if key not in verdicts:
                try:
                    number = int(eid)
                    verdicts[key] = config is None or config.passes_filter(
                        event_type_for("sysmon" if key[1] else "", number)[0], number)
                except ValueError:
                    verdicts[key] = False
            return verdicts[key]
        return test


class MftCsvReader(_Reader):
    """MFTECmd CSV output."""
    kind = "mft"

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        p = _named(path)
        if not p or "mft" not in p:
            return False
        fields = table_fields(path) if fields is None else fields
        return "Created0x10" in fields and "FileName" in fields

    @classmethod
    def time_fields(cls, row, config=None) -> list[str]:
        wanted = getattr(config, "mft_timestamp_fields", None)
        return [c for c in ("Created0x10", "LastModified0x10", "LastAccess0x10")
                if c in row and (wanted is None or c in wanted)]

    @classmethod
    def record(cls, row, place, path):
        return EvidenceRecord(
            timestamp=_normalize_ts(str(row.get("Created0x10") or "")), host="", user="", event_id="", channel="",
            artifact_path=path, source_file=str(row.get("SourceFile") or ""), fields=dict(row),
            line_number=place, artifact_kind="mft")

    @classmethod
    def wanted(cls, row, config=None):
        """A file (no directory, no NTFS metadata file) of a listed extension."""
        extensions = getattr(config, "mft_extensions", None)

        def test(r: dict) -> bool:
            name = str(r.get("FileName") or "").strip()
            if not name or name.startswith("$") or str(r.get("IsDirectory", "")).lower() in ("true", "1", "yes"):
                return False
            ext = str(r.get("Extension") or "").strip().lower()
            return not extensions or (ext if ext.startswith(".") or not ext else f".{ext}") in extensions
        return test

    @classmethod
    def moments(cls, row, config=None):
        """One time per event map_mft_record gives: each time field the
        config names and whose event type it lets through, in the mapper's
        field order, stated in the row."""
        from plugins.timeline_builder.config import TimelineConfig
        from plugins.timeline_builder.mapper.artifacts import _MFT_TS_FIELDS
        cfg = config or TimelineConfig()
        cols = [c for c, event_type, _title in _MFT_TS_FIELDS
                if c in row and c in cfg.mft_timestamp_fields and cfg.passes_filter(event_type)]

        def times(r: dict) -> list[str]:
            return [ts for ts in (_normalize_ts(str(r.get(c) or "")) for c in cols) if ts]
        return times


# MFTECmd's CSV of the NTFS change journal ($UsnJrnl:$J): the column names
# of its published output. A journal table is one by this header, whatever
# the file is called.
_USN_FIELDS = ("UpdateTimestamp", "UpdateReasons", "Name")


class UsnCsvReader(_Reader):
    """MFTECmd's change-journal CSV: one row per journal record."""
    kind = "usn"

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        if not _named(path):
            return False
        fields = table_fields(path) if fields is None else fields
        return all(f in fields for f in _USN_FIELDS)

    @classmethod
    def time_fields(cls, row, config=None) -> list[str]:
        return ["UpdateTimestamp"]

    @classmethod
    def moments(cls, row, config=None):
        """The record's time when it names a file; with a case's list of
        event types the mapper's own (the type comes from the reasons)."""
        if config is not None and config.include_event_types:
            return cls._mapped(config)

        def times(r: dict) -> list[str]:
            ts = _normalize_ts(str(r.get("UpdateTimestamp") or ""))
            return [ts] if ts and str(r.get("Name") or "").strip() else []
        return times

    @classmethod
    def record(cls, row, place, path):
        ts = _normalize_ts(str(row.get("UpdateTimestamp") or ""))
        if not ts or not str(row.get("Name") or "").strip():
            return None
        return EvidenceRecord(
            timestamp=ts, host="", user="", event_id="", channel="", artifact_path=path,
            source_file=str(row.get("SourceFile") or ""), fields=dict(row), line_number=place,
            artifact_kind="usn")


class PrefetchCsvReader(_Reader):
    """PECmd CSV output."""
    kind = "prefetch"

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        p = _named(path)
        if not p or "prefetch" not in p:
            return False
        fields = table_fields(path) if fields is None else fields
        return "ExecutableName" in fields or "LastRun" in fields

    @classmethod
    def time_fields(cls, row, config=None) -> list[str]:
        return [c for c in ("LastRun", "RunTime") if c in row]

    @classmethod
    def moments(cls, row, config=None):
        return cls._mapped(config)

    @classmethod
    def record(cls, row, place, path):
        return EvidenceRecord(
            timestamp=_normalize_ts(str(row.get("LastRun") or row.get("RunTime") or "")), host="", user="",
            event_id="", channel="", artifact_path=path, source_file=str(row.get("SourceFilename") or ""),
            fields=dict(row), line_number=place, artifact_kind="prefetch")


_REGISTRY_TS = ("LastExecuted", "ModifiedTime", "Timestamp", "NameKeyLastWrite", "ParametersKeyLastWrite")


class RegistryCsvReader(_Reader):
    """RECmd batch CSV output (UserAssist, Run keys, Services, AppCompat, etc.)."""
    kind = "registry"

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        p = _named(path)
        if not p or not any(x in p for x in ("registry", "userassist", "recmd")):
            return False
        fields = table_fields(path) if fields is None else fields
        return "BatchKeyPath" in fields or "KeyName" in fields

    @classmethod
    def time_fields(cls, row, config=None) -> list[str]:
        return [c for c in _REGISTRY_TS if c in row]

    @classmethod
    def moments(cls, row, config=None):
        return cls._mapped(config)

    @classmethod
    def record(cls, row, place, path):
        ts = _normalize_ts(str(next((row.get(c) for c in _REGISTRY_TS[:4] if row.get(c)), "")))
        return EvidenceRecord(
            timestamp=ts, host="", user="", event_id="", channel="", artifact_path=path,
            source_file=str(row.get("Filename") or ""), fields=dict(row), line_number=place,
            artifact_kind="registry")


class GenericCsvReader(_Reader):
    """Fallback for tabular tool output with Event ID + Timestamp columns.
    With ``fields`` (a table a call read, whose header the caller holds)
    the file's suffix does not matter: a workbook's or a database's sheet
    with these columns is such a table."""

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        if fields is None:
            if not _named(path, (".csv", ".tsv")):
                return False
            fields = table_fields(path)
        return _fields_have(fields, _EID_COLS) and _fields_have(fields, _TS_COLS)

    record = EvtxCsvReader.record
    wanted = EvtxCsvReader.wanted


class TimestampedCsvReader(_Reader):
    """Remote-session tables: timestamp present, no Event ID required."""
    kind = "tabular_session"

    @classmethod
    def matches(cls, path, fields=None) -> bool:
        if Path(path).name == "master_timeline.tsv" or not _named(path, (".csv", ".tsv")):
            return False
        fields = table_fields(path) if fields is None else fields
        if _fields_have(fields, _EID_COLS) and _fields_have(fields, _TS_COLS):
            return False
        return _fields_have(fields, _GENERIC_TS_COLS)

    @classmethod
    def moments(cls, row, config=None):
        """The row's moment, while the case's list lets session rows in."""
        if config is not None and not config.passes_filter("session_activity", None):
            return lambda _r: []
        return super().moments(row, config)

    @classmethod
    def record(cls, row, place, path):
        ts = _normalize_ts(_pick_time(row))
        if not ts:
            return None
        desc_bits = [(c, v) for c in _DESC_COLS for v in [_pick(row, (c,))] if v]
        return EvidenceRecord(
            timestamp=ts, host=_pick(row, _HOST_COLS), user=account_cell(row), event_id="0",
            channel=_pick(row, _CHANNEL_COLS) or "tabular", artifact_path=path, source_file=Path(path).name,
            fields={**dict(row), "_seed_fields": dict(desc_bits[:4])}, line_number=place,
            artifact_kind="tabular_session")


def read_inline_rows(rows: list[dict], *, artifact_path: str = "") -> Iterator[EvidenceRecord]:
    """The rows a call returned (a table query's, a search's hits) as
    records: those that state an event id and a time. A row's place is the
    table's data-row number the table tools attach (``_row``), else its
    place in the result."""
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            continue
        place = row.get("_row")
        rec = EvtxCsvReader.record(row, int(place) if isinstance(place, int) or str(place).isdigit() else i,
                                   artifact_path)
        if rec is not None:
            yield EvidenceRecord(**{**rec.__dict__, "source_file": ""})


_READERS = (
    MftCsvReader,
    UsnCsvReader,
    PrefetchCsvReader,
    RegistryCsvReader,
    EvtxCsvReader,
    GenericCsvReader,
    TimestampedCsvReader,
)


def reader_for_path(path: str | Path, fields: set[str] | None = None):
    """The reader that accepts the table, or None: no reader binds it and
    its rows enter no timeline (the seed names it "not ingested")."""
    for reader in _READERS:
        if reader.matches(path, fields):
            return reader
    return None

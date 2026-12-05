"""Deterministic forensic normalization — EvidenceRecord → NormalizedTimelineEvent."""
from __future__ import annotations

from dataclasses import dataclass

from plugins.timeline_builder.config import TimelineConfig
from plugins.timeline_builder.models import EvidenceRecord, NormalizedTimelineEvent

# Windows Security Event ID → (event_type, short title, source artifact template).
# The types follow Microsoft's meaning of each id: 4634 is a logoff, 4648 a
# logon with explicit credentials, 4672 the privileges given at an
# administrative logon (bookkeeping beside every such logon, no escalation).
_EID_MAP: dict[int, tuple[str, str, str]] = {
    4624: ("successful_logon", "User logged on", "Windows Security Event Log (Event ID 4624)"),
    4625: ("failed_logon", "Failed logon", "Windows Security Event Log (Event ID 4625)"),
    4634: ("user_logoff", "User logged off", "Windows Security Event Log (Event ID 4634)"),
    4648: ("explicit_credential_logon", "Explicit credential logon", "Windows Security Event Log (Event ID 4648)"),
    4672: ("special_privileges", "Special privileges assigned", "Windows Security Event Log (Event ID 4672)"),
    4688: ("process_execution", "Process executed", "Windows Security Event Log (Event ID 4688)"),
    4689: ("process_termination", "Process terminated", "Windows Security Event Log (Event ID 4689)"),
    4698: ("persistence_scheduled_task", "Scheduled task created", "Windows Security Event Log (Event ID 4698)"),
    4697: ("persistence_service", "Windows service installed", "Windows Security Event Log (Event ID 4697)"),
    5140: ("network_share_access", "Network share accessed", "Windows Security Event Log (Event ID 5140)"),
    5145: ("network_share_access", "Network share object checked", "Windows Security Event Log (Event ID 5145)"),
    5156: ("network_connection", "Network connection allowed", "Windows Security Event Log (Event ID 5156)"),
    7045: ("persistence_service", "Windows service installed", "Windows Security Event Log (Event ID 7045)"),
}

# Sysmon's event ids by the names its documentation gives them (the vendor's
# published schema). An id says what kind of record it is, never what the
# record means: any file creation is 11 and any registry write is 12 to 14,
# so none of them is typed as an executable or as persistence. Every other
# Sysmon id is a windows_event titled by its row.
_SYSMON_EIDS: dict[int, tuple[str, str]] = {
    1: ("process_execution", "Process created"),
    3: ("network_connection", "Network connection detected"),
    5: ("process_termination", "Process terminated"),
    7: ("image_loaded", "Image loaded"),
    11: ("file_created", "File created"),
    12: ("registry_change", "Registry object created or deleted"),
    13: ("registry_change", "Registry value set"),
    14: ("registry_change", "Registry key or value renamed"),
    22: ("dns_query", "DNS query"),
    23: ("file_deleted", "File deleted (archived)"),
    26: ("file_deleted", "File deleted"),
}

# The cells of an event row a timeline row shows: EvtxECmd's map columns
# (its published CSV layout: the map's description, the subject, the
# remote host, the mapped payload cells, the executable) and the names
# Windows' event data and SIEM exports give the same things. Never the raw
# Payload column, which is the whole record again.
_FIELD_COLUMNS = (
    "MapDescription", "UserName", "RemoteHost", "PayloadData1", "PayloadData2", "PayloadData3",
    "PayloadData4", "PayloadData5", "PayloadData6", "ExecutableInfo", "Details", "IpAddress",
    "Logon Type", "logon_type", "TargetUserName", "SubjectUserName", "ProcessName", "CommandLine",
    "Image", "ParentImage",
)
_FIELD_CHARS = 300


@dataclass
class MapContext:
    original_tool: str = ""
    evidence_reference: str = ""
    call_id: str = ""
    # The one host behind the table being mapped (core.provenance.table_origin),
    # for a row that names none: a parser's table of one machine's file
    # table or journal has no host column.
    host: str = ""


def _source_artifact(rec: EvidenceRecord, eid: int) -> str:
    ch = (rec.channel or "").lower()
    if "sysmon" in ch:
        return f"Sysmon Event Log (Event ID {eid})"
    if "security" in ch or "microsoft-windows-security" in ch:
        return f"Windows Security Event Log (Event ID {eid})"
    if rec.channel:
        return f"Windows Event Log — {rec.channel} (Event ID {eid})"
    mapped = _EID_MAP.get(eid)
    if mapped:
        return mapped[2]
    return f"Windows Event Log (Event ID {eid})"


def event_type_for(channel: str, eid: int) -> tuple[str, str]:
    """``(event type, title)`` of a Windows event by its channel and id; the
    title is "" for an id no map names (the row's own description titles
    it). The one lookup behind the mapper and the seed's admission test."""
    if "sysmon" in (channel or "").lower():
        return _SYSMON_EIDS.get(eid, ("windows_event", ""))
    if eid in _EID_MAP:
        return _EID_MAP[eid][0], _EID_MAP[eid][1]
    return "windows_event", ""


def _event_type_and_title(rec: EvidenceRecord, eid: int) -> tuple[str, str]:
    event_type, title = event_type_for(rec.channel, eid)
    if not title:
        # (EvtxECmd's MapDescription: its map's name for the event.)
        title = str(rec.fields.get("MapDescription") or "").strip()[:120] or f"Windows event {eid}"
    return event_type, title


def cut(value) -> str:
    return str(value).strip()[:_FIELD_CHARS]


def render_fields(fields: dict[str, str]) -> str:
    """A description from an event's fields: every field, named."""
    return "; ".join(f"{k}: {v}" for k, v in fields.items())


def _event_fields(rec: EvidenceRecord) -> dict[str, str]:
    """The row's cells a timeline row shows (_FIELD_COLUMNS), each cut."""
    f = rec.fields
    out: dict[str, str] = {}
    for key in _FIELD_COLUMNS:
        val = f.get(key) or f.get(key.replace(" ", ""))
        if val and str(val).strip():
            out[key] = cut(val)
    return out


def _build_description(rec: EvidenceRecord, eid: int, fields: dict[str, str]) -> str:
    """Every mapped field (two records of one second differ in a later
    payload cell), then the log the row came from."""
    parts = [render_fields(fields)] if fields else []
    if rec.source_file:
        parts.append(f"Source file: {_basename(rec.source_file)}")
    return "; ".join(parts) or f"Event ID {eid} recorded on {rec.host or 'unknown host'}."


def _basename(p: str) -> str:
    return p.replace("\\", "/").rsplit("/", 1)[-1]


def map_record(
    rec: EvidenceRecord,
    ctx: MapContext,
    config: TimelineConfig,
) -> NormalizedTimelineEvent | list[NormalizedTimelineEvent] | None:
    if rec.artifact_kind != "windows_event":
        from plugins.timeline_builder.mapper.artifacts import map_artifact_records
        events = map_artifact_records(rec, ctx, config)
        return events if len(events) != 1 else events[0] if events else None
    try:
        eid = int(rec.event_id)
    except (TypeError, ValueError):
        return None
    event_type, title = _event_type_and_title(rec, eid)
    if not config.passes_filter(event_type, eid):
        return None
    source = _source_artifact(rec, eid)
    fields = _event_fields(rec)
    desc = _build_description(rec, eid, fields)
    record_ref = f"{rec.artifact_path}:{rec.line_number}:{eid}"
    return NormalizedTimelineEvent(
        timestamp=rec.timestamp,
        host=rec.host or ctx.host,
        user=rec.user,
        event_type=event_type,
        title=title,
        description=desc,
        source_artifact=source,
        source_identifier=f"EID-{eid}",
        original_tool=ctx.original_tool,
        evidence_reference=ctx.evidence_reference,
        record_ref=record_ref,
        facts={
            "event_id": eid,
            "channel": rec.channel,
            "line": rec.line_number,
            "artifact": rec.artifact_path,
            "fields": fields,
        },
    )

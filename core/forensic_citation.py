"""A citation an analyst can read, check, and go look up.

The failure class
=================
Evidence without a *citation*: Supporting Evidence as raw tool output
pushed through a fixed field template by column position, with no check
that the value in a slot is of that kind. A line of ``fls`` output
becomes::

    Timestamp: d/d 1234-128-1:
    Machine: Documents and Settings
    User: ProgramData

None of those are a timestamp, a machine or a user. The renderer simply
assigns column 0 → timestamp, column 1 → machine, column 2 → user. Beside
it, provenance reads ``Source File: evidence_index call_id=21 / Line: 1`` —
an internal identifier that tells a reader nothing about where in the
evidence the fact lives — and 40 lines of hexdump are pasted in as
"description".

What a citation actually is
===========================
The reference an analyst would write by hand:

    HOST01 · Windows Event Log Security.evtx · Event 4624 ·
    2031-02-04 12:00:00 UTC

Five parts, each optional, each *earned*: which host, which artifact (named
by what it is, not by the path Atlas happened to write it to), which record
inside it, when, and the specific value being relied on.

The rule that keeps it honest — and the one whose absence produces the
nonsense above — is that **a field is only labelled when the value has been
validated as that kind of thing**. A timestamp must parse as a time. An
event id must be numeric. A host must look like a host name. Anything that
cannot be identified is not given a label at all: it is shown as a quoted
excerpt, which is honest and still useful. Atlas would rather say less than
say something false about its own evidence.
"""
from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional

# ── artifact naming ──────────────────────────────────────────────────────
#
# An analyst cites "the Security event log", not
# "analysis/SRV-01_Security_evtx.csv". Map a produced path back to the
# artifact it represents, generically.
_ARTIFACT_KINDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)security\.evtx|_security_evtx"), "Windows Event Log"),
    (re.compile(r"(?i)\.evtx($|\.)|_evtx\.csv$|evtxecmd|"
                r"windows\s+\w*\s*event\s+log"), "Windows Event Log"),
    (re.compile(r"(?i)\$mft|_mft\.csv$|mftecmd"), "NTFS Master File Table"),
    (re.compile(r"(?i)\$usnjrnl|usnjrnl|_j\.bin$"), "NTFS USN Journal"),
    (re.compile(r"(?i)ntuser\.dat|usrclass\.dat"), "User Registry Hive"),
    (re.compile(r"(?i)(^|[\\/])(system|software|sam)$|\.hve$|regripper|recmd"),
     "Registry Hive"),
    (re.compile(r"(?i)amcache"), "Amcache"),
    (re.compile(r"(?i)prefetch|\.pf$"), "Prefetch"),
    # "fw" as its own path segment or name prefix — evidence/fw/2024-05-01.log
    # is a firewall log, and citing it as a generic "Log File" loses the one
    # thing that makes it answer an exfiltration question.
    (re.compile(r"(?i)firewall|(?:^|[\\/])fw(?:[-_./]|$)"),
     "Firewall Log"),
    (re.compile(r"(?i)\.pcap(ng)?$"), "Packet Capture"),
    (re.compile(r"(?i)srum|srudb"), "SRUM"),
    (re.compile(r"(?i)bodyfile|mactime|timeline"), "Filesystem Timeline"),
    (re.compile(r"(?i)\.log$"), "Log File"),
)

# Windows event ids worth naming in plain language. Not a lookup the
# investigation depends on — purely so a citation reads like a sentence.
_EVENT_MEANINGS: dict[str, str] = {
    "4624": "successful logon", "4625": "failed logon",
    "4634": "logoff", "4648": "explicit-credential logon",
    "4672": "special privileges assigned", "4688": "process created",
    "4697": "service installed", "4720": "user account created",
    "4726": "user account deleted", "4738": "user account changed",
    "4768": "Kerberos TGT requested", "4769": "Kerberos service ticket",
    "4776": "credential validation", "4778": "session reconnected",
    "4779": "session disconnected", "5140": "network share accessed",
    "5145": "share object checked", "7045": "service installed",
    "1102": "audit log cleared", "104": "event log cleared",
    "4104": "PowerShell script block", "4103": "PowerShell pipeline",
    "1116": "malware detected", "1117": "malware action taken",
}

_TS_PATTERNS = (
    re.compile(r"\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)"),
    re.compile(r"\b(\d{4}/\d{2}/\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)"),
)
_HOST_RE = re.compile(r"(?i)^[a-z][a-z0-9._-]{1,62}$")
# An EvtxECmd CSV row: RecordNumber,EventRecordId,TimeCreated,EventId,Level,
# Provider,Channel,… — the shape of the exporter, so the event id and the
# channel can be read from position without any phrasing in the text.
_EVTXECMD_ROW_RE = re.compile(
    r"^\d+,\d+,\d{4}-\d{2}-\d{2}[ T][\d:.]+,(\d{1,5}),[^,]*,[^,]*,([^,]+),")
_FILE_TOKEN_RE = re.compile(
    r"(?i)\b([\w$][\w$.-]*\.(?:evtx|evt|csv|tsv|hve|hive|dat|pf|lnk|log|txt|"
    r"json|jsonl|bin|raw|vmdk|e01|pcap|sqlite|db))\b")


# What a line search prints before a hit: "<file>:<line>:" or "<line>:".
GREP_PREFIX_RE = re.compile(r"^(?:[^:\n]{1,300}:)?\d+:")


def evtxecmd_fields(text: str) -> dict[str, str]:
    """Columns of an EvtxECmd CSV row, by the exporter's fixed order:
    RecordNumber, EventRecordId, TimeCreated, EventId, Level, Provider,
    Channel, ProcessId, ThreadId, Computer, ChunkNumber, UserId,
    MapDescription, UserName, RemoteHost, PayloadData1… Empty when the
    row is not one. The row is read as CSV (a quoted cell may hold a
    comma), also behind a search's "<file>:<line>:" prefix; its account is
    the row's account cell (core.table_rows.account_cell).

    Known limit: a record whose quoted cell holds a line break reaches
    this as its first line only. The cells after the break are then
    missing, never shifted into other columns."""
    first = next((ln for ln in str(text or "").splitlines() if ln.strip()), "")
    first = first.lstrip("\ufeff").strip()
    if not _EVTXECMD_ROW_RE.match(first):
        first = GREP_PREFIX_RE.sub("", first, count=1)
        if not _EVTXECMD_ROW_RE.match(first):
            return {}
    try:
        cols = next(csv.reader([first]), [])
    except csv.Error:
        return {}
    def col(i: int) -> str:
        return cols[i].strip() if len(cols) > i else ""
    # …Computer(9), ChunkNumber(10), UserId(11), MapDescription(12),
    # UserName(13), RemoteHost(14), PayloadData1-6 (15-20).
    from core.table_rows import account_cell
    user = account_cell({"UserName": col(13), **{f"PayloadData{n}": col(14 + n) for n in range(1, 7)}})
    out = {
        "timestamp": col(2), "event_id": col(3), "channel": col(6),
        "computer": col(9), "description": col(12), "user": user,
        "remote_host": col(14),
    }
    # MapDescription is prose; when the exporter has no map the column is a
    # payload fragment, which is not a description.
    if out["description"] and (out["description"].startswith(("{", '""')) or
                               len(out["description"]) > 120):
        out["description"] = ""
    return out


def _artifact_from_text(text: str) -> str:
    """Name the artifact a record came from, from the record itself.

    A citation built from the analyst's own locator ("file01 Security.evtx
    EventID 4720 at …") or from a trace window has no file path to name —
    the source field says ``supporting_evidence`` or ``trace call_id=108``,
    and that was printed as the artifact.
    """
    body = str(text or "")
    m = _FILE_TOKEN_RE.search(body)
    if m:
        return m.group(1)
    m = _EVTXECMD_ROW_RE.match(body.lstrip())
    if m:
        return f"{m.group(2).strip()}.evtx"
    return ""
_EVENT_ID_RE = re.compile(r"(?i)\b(?:event\s*(?:id)?|eid)[\s:#]*(\d{1,5})\b")
_MFT_ENTRY_RE = re.compile(r"(?i)\b(?:mft\s*entry|entrynumber)[\s:#]*(\d{1,9})\b")

# Output that must never reach a report body as "evidence text".
_HEXDUMP_RE = re.compile(r"^\s*[0-9a-f]{8}(\s+[0-9a-f]{2}){4,}", re.I | re.M)
_BASE64ISH_RE = re.compile(r"^[A-Za-z0-9+/=]{200,}$")

MAX_QUOTE_CHARS = 240


def artifact_kind(path_or_name: str) -> str:
    """What kind of forensic artifact this is, in an analyst's words."""
    text = str(path_or_name or "")
    for pattern, label in _ARTIFACT_KINDS:
        if pattern.search(text):
            return label
    return ""


def artifact_display_name(path_or_name: str) -> str:
    """The artifact's own name, not the working path Atlas wrote it to.

    ``analysis/SRV-01_Security_evtx.csv`` cites as ``Security.evtx``:
    the reader needs the artifact, not Atlas's intermediate file.
    """
    raw = str(path_or_name or "").replace("\\", "/").rstrip("/")
    if not raw:
        return ""
    base = raw.rsplit("/", 1)[-1]
    # Undo the "<host>_<Artifact>_evtx.csv" shape our own exporters produce.
    m = re.match(r"(?i)^(?:[a-z0-9.-]+_)?(.+?)_evtx\.csv$", base)
    if m:
        return f"{m.group(1)}.evtx"
    m = re.match(r"(?i)^(?:[a-z0-9.-]+_)?(.+?)\.(csv|json|txt)$", base)
    if m and artifact_kind(base):
        inner = m.group(1)
        if inner.lower().endswith((".evtx", ".dat", ".hve", ".log")):
            return inner
    return base


def normalize_timestamp(value: Any) -> str:
    """A timestamp only if it really is one — otherwise ``""``.

    This single check is what stops ``d/d 1234-128-1:`` being published
    under the label "Timestamp".
    """
    text = str(value or "").strip()
    if not text:
        return ""
    # A field value is short; a whole record is not. The old 64-character
    # cap meant no CSV row ever yielded a time — the attack timeline came
    # out empty and citations lost their timestamps. The regex, not the
    # length, is what keeps "d/d 1234-128-1" from being called a time;
    # the first match in a record is its own timestamp (EvtxECmd, MFTECmd
    # and timeline exports all lead with it).
    text = text[:4000]
    for pattern in _TS_PATTERNS:
        m = pattern.search(text)
        if m:
            date, clock = m.group(1).replace("/", "-"), m.group(2)
            if len(clock) == 5:
                clock += ":00"
            suffix = " UTC" if re.search(r"(?i)\bUTC\b|Z\b|\+00:?00", text) else ""
            return f"{date} {clock}{suffix}"
    return ""


def host_name_forms(label: str) -> list[str]:
    """The names a machine labelled ``label`` may call itself in a log.

    ``PROD-SQL-02`` appears as ``prod-sql-02``, ``sql-02``, ``prodsql02`` or
    ``sql02``; ``CORP-FILE01`` as ``file01``. The whole label (before a
    first dot), with and without its dashes, and every dash-separated
    suffix of the lexical shape of a machine's short name: it carries a
    digit and a letter (srv01, sql-02, ab1cd2e). A suffix of letters alone
    is a word of the text (laptop of jane-laptop, server of ACME-SERVER),
    one of digits alone a number (4471 of WKSTN-4471); neither binds, the
    rule own_assets._short_names applies for its appositions. Anything
    under four characters is dropped: it matches half the words in a log.
    Ceiling: a letters-only machine name behind a prefix (CORP-MAIL for a
    machine calling itself MAIL) is found only by its whole label; the
    remedy is a label typed the way the machine names itself.
    """
    lab = str(label or "").lower().split(".", 1)[0]
    parts = [p for p in lab.split("-") if p]
    forms: list[str] = []
    for i in range(len(parts)):
        for form in ("-".join(parts[i:]), "".join(parts[i:])):
            if len(form) < 4 or form in forms:
                continue
            if i == 0 or (any(c.isdigit() for c in form) and any(c.isalpha() for c in form)):
                forms.append(form)
    return forms


def host_mentioned(label: str, text: str) -> bool:
    """Does ``text`` refer to the case host ``label``?

    Logs write the machine as it calls itself — ``srv01.example.local``
    — while the evidence table calls it ``CORP-SRV01``. Matching the label
    verbatim missed every record, so citations lost their host.
    """
    low = str(text or "").lower()
    if not low:
        return False
    # "_" is a delimiter here, not a word character: extracts are named
    # node7_System.evtx, and the host is the part before the underscore.
    return any(re.search(rf"(?<![a-z0-9-]){re.escape(form)}(?![a-z0-9-])", low)
               for form in host_name_forms(label))


@lru_cache(maxsize=64)
def host_form_owners(hosts: tuple[str, ...]) -> Mapping[str, str]:
    """Which host of ``hosts`` each written name names: lower-case name ->
    label. A host owns its whole label (dots kept: an address, a short
    label such as WS1 that has no name form) and each of its name forms
    (host_name_forms) no other host of the set has. A form two hosts share
    (dc01 of HQ-DC01 and BR-DC01) names neither; a form that is another
    host's whole label is that host's (dc01 beside CORP-DC01 names DC01).
    The one owner map of the case's host names: names_host and
    own_assets._short_names read it."""
    whole: dict[str, str] = {}
    for h in hosts:
        if str(h or "").strip():
            whole.setdefault(str(h).strip().lower(), str(h).strip())
    shared: dict[str, set[str]] = {}
    for h in whole.values():
        for form in host_name_forms(h):
            if form not in whole:
                shared.setdefault(form, set()).add(h)
    return MappingProxyType({**whole, **{f: next(iter(hs)) for f, hs in shared.items() if len(hs) == 1}})


@lru_cache(maxsize=64)
def _host_name_res(hosts: tuple[str, ...]) -> Mapping[str, re.Pattern[str]]:
    """Per host (lower-case label) one pattern over the names it owns,
    with host_mentioned's delimiters: a name inside a longer dashed or
    alphanumeric name (WS1 in CORP-WS1, WS10 or WS1-OLD) is another name."""
    names: dict[str, list[str]] = {}
    for form, host in host_form_owners(hosts).items():
        names.setdefault(host.lower(), []).append(form)
    return MappingProxyType({h: re.compile(
        "(?<![a-z0-9-])(?:" + "|".join(re.escape(f) for f in sorted(fs, key=len, reverse=True)) + ")(?![a-z0-9-])")
        for h, fs in names.items()})


def names_host(label: str, text: str, hosts: Iterable[str] = ()) -> bool:
    """Does ``text`` name the host ``label`` and no other host of the case
    (``hosts``) by that name? The names are the ones ``label`` owns among
    the case's hosts (host_form_owners), so a short name two hosts share
    names neither. host_mentioned asks the same of one label alone."""
    lab, low = str(label or "").strip(), str(text or "").lower()
    if not lab or not low:
        return False
    pool = tuple(dict.fromkeys([*(str(h).strip() for h in hosts if str(h or "").strip()), lab]))
    owner = host_form_owners(pool).get(lab.lower(), lab)
    rx = _host_name_res(pool).get(owner.lower())
    return bool(rx and rx.search(low))


def hosts_named(text: str, hosts: Iterable[str]) -> list[str]:
    """The hosts of ``hosts`` that ``text`` names (names_host), in order."""
    pool, low = tuple(dict.fromkeys(str(h).strip() for h in hosts if str(h or "").strip())), str(text or "").lower()
    if not pool or not low:
        return []
    owners, res = host_form_owners(pool), _host_name_res(pool)
    return [h for h in pool if (rx := res.get(owners[h.lower()].lower())) is not None and rx.search(low)]


def looks_like_host(value: Any, known_hosts: Iterable[str] = ()) -> bool:
    """A host name, not merely a string sitting in the host column."""
    text = str(value or "").strip()
    if not text or " " in text or "/" in text or "\\" in text:
        return False
    known = {h.lower() for h in known_hosts if h}
    if known and text.lower() in known:
        return True
    if not _HOST_RE.match(text):
        return False
    # Reject things that are plainly filesystem nouns rather than machines.
    return not text.lower().endswith(
        (".exe", ".dll", ".txt", ".csv", ".log", ".evtx", ".dat"))


def is_binary_noise(text: str) -> bool:
    """Hexdumps and opaque blobs are not quotable evidence."""
    body = str(text or "")
    if not body.strip():
        return True
    if _HEXDUMP_RE.search(body):
        return True
    stripped = body.strip()
    if _BASE64ISH_RE.match(stripped):
        return True
    printable = sum(1 for c in stripped[:400]
                    if c.isprintable() or c in "\t\n\r")
    return bool(stripped) and printable / min(len(stripped), 400) < 0.85


def summarize_opaque(text: str, *, label: str = "binary content") -> str:
    """What to print instead of pasting a hexdump into a report."""
    body = str(text or "")
    n = len(body.encode("utf-8", "replace"))
    return f"[{label}, {n:,} bytes — not reproduced; see the source artifact]"


def quote_excerpt(text: str, *, limit: int = MAX_QUOTE_CHARS) -> str:
    """A short, single-line excerpt safe to place in a report."""
    body = " ".join(str(text or "").split())
    if not body:
        return ""
    if len(body) <= limit:
        return body
    return body[:limit].rstrip() + " …"


# The provenance of a line of the analyst's evidence text that no cited call
# holds field by field (core.evidence_resolver._prose_call): it is quoted as
# the analyst's words and labelled with no host, file, record, time or call.
ANALYST_NOTE = "analyst_note"


@dataclass
class Citation:
    """Where a statement's support actually lives."""

    host: str = ""
    artifact: str = ""
    kind: str = ""
    record: str = ""
    timestamp: str = ""
    excerpt: str = ""
    call_id: Optional[int] = None
    provenance: str = "direct"
    extra: dict[str, Any] = field(default_factory=dict)

    def render(self, *, with_excerpt: bool = True, language: str = "en") -> str:
        """One line an analyst can act on.

        ``HOST01 · Windows Event Log Security.evtx · Event 4624
        (successful logon) · 2031-02-04 12:00:00 UTC``

        A provenance other than direct is named in the report's language
        (core.report_i18n; a label the glossary does not hold prints as it
        is). An analyst's note is that label and the quote: no field stands
        beside words no cited call holds.
        """
        from core.report_i18n import t
        if self.provenance == ANALYST_NOTE:
            head = t(ANALYST_NOTE, language)
            return head + (f' — "{self.excerpt}"' if with_excerpt and self.excerpt else "")
        parts: list[str] = []
        if self.host:
            parts.append(self.host)
        if self.artifact:
            parts.append(f"{self.kind} {self.artifact}".strip())
        elif self.kind:
            parts.append(self.kind)
        if self.record:
            parts.append(self.record)
        if self.timestamp:
            parts.append(self.timestamp)
        head = " · ".join(parts) if parts else "source not identified"
        if self.provenance and self.provenance != "direct":
            head += f" ({t(self.provenance, language)})"
        if with_excerpt and self.excerpt:
            head += f' — "{self.excerpt}"'
        return head

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "artifact": self.artifact, "kind": self.kind,
            "record": self.record, "timestamp": self.timestamp,
            "excerpt": self.excerpt, "call_id": self.call_id,
            "provenance": self.provenance, "rendered": self.render(),
        }


def describe_record(text: str, *, source: str = "") -> str:
    """Name the specific record a citation points at, when it is knowable.

    Event ids, MFT entries and line numbers are the three that actually
    help someone re-find the fact. Everything else stays unlabelled rather
    than guessed.
    """
    body = str(text or "")
    m = _EVENT_ID_RE.search(body) or _EVTXECMD_ROW_RE.match(body.lstrip())
    if m:
        eid = m.group(1)
        meaning = _EVENT_MEANINGS.get(eid)
        return f"Event {eid}" + (f" ({meaning})" if meaning else "")
    m = _MFT_ENTRY_RE.search(body) or _MFT_ENTRY_RE.search(str(source or ""))
    if m:
        return f"MFT entry {m.group(1)}"
    return ""


def _record_from_ref(record_ref: str, kind: str) -> str:
    """Read the record identifier out of a ``path:line:id`` RecordRef.

    Only trusted for artifacts where the trailing number is genuinely a
    record id: on an event log it is the Event ID, which is what an analyst
    would cite. Elsewhere the line number is the honest answer. `kind` is
    passed in rather than re-derived so the label can never disagree with
    the artifact kind printed beside it.
    """
    ref = str(record_ref or "")
    parts = ref.split(":")
    if len(parts) < 3:
        return ""
    line_part, id_part = parts[-2].strip(), parts[-1].strip()
    if not id_part.isdigit():
        return ""
    if kind == "Windows Event Log":
        meaning = _EVENT_MEANINGS.get(id_part)
        return f"Event {id_part}" + (f" ({meaning})" if meaning else "")
    if line_part.isdigit():
        return f"record {id_part}"
    return ""


def prose_fields(text: str, known_hosts: Iterable[str] = (), case_dir: Any = None) -> dict[str, str]:
    """The fields a citation takes from a text's own words, each "" when the
    words name none: ``artifact`` (the file token, _artifact_from_text),
    ``timestamp`` (normalize_timestamp), ``record`` (describe_record) and
    ``host`` (the one case host the text names, record_host). The one place
    they are read: citation_from_event labels with them, and the check that
    decides whether a line of the analyst's text may carry a call's label
    looks for exactly these in that call (core.evidence_resolver._prose_call)."""
    body = str(text or "")
    return {"artifact": _artifact_from_text(body), "timestamp": normalize_timestamp(body),
            "record": describe_record(body), "host": record_host({"text": body}, known_hosts, case_dir)}


def record_host(event: dict[str, Any], known_hosts: Iterable[str] = (), case_dir: Any = None) -> str:
    """The case host a resolved evidence event belongs to, by the record,
    never by the claim: the host its source path names (the case's label as
    a token of the path, core.evidence_links.host_of_path, so a file named
    after its host is that host's), then a host-shaped host field, then the
    one case host its text names. "" when none names one, or when the text
    names two: a record that names the host it came from and a host it
    reached decides nothing by itself."""
    ev = event if isinstance(event, dict) else {}
    hosts = [str(h) for h in known_hosts if h]
    source = str(ev.get("record_ref") or ev.get("source") or "")
    source_path = source.split(":")[0] if source else ""
    if source_path and (hosts or case_dir) and not source_path.startswith(("trace call_id", "evidence_index")):
        from core.evidence_links import host_of_path
        # With the case root the Evidence Links resolve an image not named
        # after its host; the label as a path token works either way.
        named = host_of_path(case_dir, source_path.split("::", 1)[0], hosts=hosts or None)
        if named:
            return named
    host = str(ev.get("host") or "").strip()
    if host and looks_like_host(host, hosts):
        return host
    low = str(ev.get("text") or "").lower()
    mentioned = [h for h in hosts if host_mentioned(h, low)]
    return mentioned[0] if len(mentioned) == 1 else ""


def citation_from_event(
    event: dict[str, Any],
    *,
    known_hosts: Iterable[str] = (),
    claim_host: str = "",
    case_dir: Any = None,
) -> Citation:
    """Build a citation from a resolved evidence event, field by field.

    Every field is validated before it is accepted. An event whose fields
    cannot be identified still produces a usable citation — it just carries
    an excerpt instead of inventing structure. The host is the record's
    (record_host); ``claim_host`` stands in only when the record names none.
    """
    ev = event if isinstance(event, dict) else {}
    text = str(ev.get("text") or "")
    if str(ev.get("provenance") or "") == ANALYST_NOTE:
        # The analyst's words, held by no cited call: quoted, with no field
        # read out of them and no host of the claim standing in.
        return Citation(excerpt=summarize_opaque(text) if is_binary_noise(text) else quote_excerpt(text),
                        provenance=ANALYST_NOTE)
    source = str(ev.get("record_ref") or ev.get("source") or "")
    source_path = source.split(":")[0] if source else ""
    # What the text's own words name (prose_fields), for the fields the
    # event's source does not carry.
    words = prose_fields(text, known_hosts, case_dir)
    # A record read as data from a call's saved result states its own
    # place, time, host and text (core.evidence_resolver._row_event): none
    # of them is read out of its words (their first date, a host they
    # mention), and its text, already cut to the fields that matter, is
    # quoted whole.
    typed = bool(ev.get("record"))

    host = record_host({**ev, "text": ""} if typed else ev, known_hosts, case_dir) or str(claim_host or "").strip()

    # A line of the analyst's evidence text a cited call verified: its kind
    # comes from the verified file token alone, never from other words.
    prose = source_path == "supporting_evidence"
    if not source_path or prose or source_path.startswith(("trace call_id", "evidence_index")):
        source_path = words["artifact"]
    artifact = artifact_display_name(source_path) if source_path else ""
    # The event's own description of where it came from ("Windows Security
    # Event Log") is often more informative than the working file Atlas
    # wrote, so it participates in identifying the kind.
    kind = artifact_kind(source_path or artifact) or ("" if prose else (
        artifact_kind(str(ev.get("source_artifact") or "")) or artifact_kind(text)))

    timestamp = normalize_timestamp(ev.get("timestamp")) or ("" if typed else words["timestamp"])
    if typed and timestamp and ev.get("time_label"):
        timestamp = f"{ev['time_label']} {timestamp}"

    # A RecordRef is written "<artifact>:<line>:<record id>" — for an event
    # log that trailing id is the Event ID, which is far more useful to a
    # reader than the row offset it sits at.
    record = str(ev.get("record") or "") if typed else _record_from_ref(source, kind)
    if not record:
        record = words["record"] or describe_record("", source=source)
    if not record:
        line = ev.get("line")
        if isinstance(line, int) and line > 0 and artifact:
            record = f"line {line}"

    if is_binary_noise(text):
        excerpt = summarize_opaque(text)
    else:
        excerpt = " ".join(text.split()) if typed else quote_excerpt(text)

    return Citation(
        host=host,
        artifact=artifact,
        kind=kind,
        record=record,
        timestamp=timestamp,
        excerpt=excerpt,
        call_id=ev.get("call_id") if isinstance(ev.get("call_id"), int) else None,
        provenance=str(ev.get("provenance") or "direct"),
    )


def render_citations(
    events: Iterable[dict[str, Any]],
    *,
    known_hosts: Iterable[str] = (),
    limit: int = 8,
    case_dir: Any = None,
    language: str = "en",
) -> str:
    """A Supporting Evidence block a human can read.

    Deduplicated, capped, and rendered as a list of references rather than
    a transcript of tool output.
    """
    seen: set[str] = set()
    lines: list[str] = []
    total = 0
    for ev in events:
        total += 1
        cite = citation_from_event(ev, known_hosts=known_hosts, case_dir=case_dir)
        rendered = cite.render(language=language)
        key = rendered.lower()
        if key in seen:
            continue
        seen.add(key)
        if len(lines) < limit:
            suffix = (f"  \n  `call_id={cite.call_id}`"
                      if cite.call_id is not None else "")
            lines.append(f"- {rendered}{suffix}")
    if not lines:
        return ""
    if total > len(lines):
        lines.append(f"- …and {total - len(lines)} further record(s) in the "
                     "execution trace")
    return "\n".join(lines)


# A citation line the finding tool wrote itself, from a tool output that
# carried a value the analyst's evidence omitted. The finding keeps the
# mark, so the trace says which citations were machine-added; a report
# shows the citation without it.
MACHINE_CITATION_MARK = "[auto-cite from tool output]"
_MACHINE_CITATION_MARK_RE = re.compile(
    r"(?m)^[ \t]*" + re.escape(MACHINE_CITATION_MARK) + r"[ \t]*")


def strip_machine_citation_mark(text: str) -> str:
    """``text`` without the mark that opens a machine-added citation line."""
    return _MACHINE_CITATION_MARK_RE.sub("", text or "")


# Baseline entries of tools whose output is the run's own state rather than
# anything read from the evidence: a reasoning step, a recorded finding or
# note, the claim graph and its snapshots, coverage and accuracy over the
# trace, exports, the brain, job control, response actions, protocol
# bookkeeping. Whole namespaces where every tool is of that kind; for misc,
# which mixes parsers with bookkeeping, the bookkeeping verbs. The set is
# pinned tool by tool against the registered servers in the tests, so a new
# tool is classified when it is added. An unlisted tool counts as evidence:
# the gates then err towards refusing, never towards letting a claim rest on
# a partial view.
_OWN_WORDS_CMD_PREFIXES = (
    "<py>:reason_", "<py>:dair_", "<py>:claim_", "<py>:coverage_",
    "<py>:accuracy_", "<py>:export_", "<py>:brain_", "<py>:job_",
    "<py>:respond_", "<py>:atlas_", "<py>:correlate_",
    "<py>:misc_record_", "<py>:misc_start_", "<py>:misc_clear_",
    "<py>:misc_get_", "<py>:misc_current_", "<py>:misc_export_",
    "<py>:misc_write_", "<py>:misc_update_", "<py>:misc_supersede_",
    "<py>:misc_list_investigation_", "<py>:misc_launch_", "<py>:misc_serve_",
    "<py>:misc_symlink_", "<py>:misc_knowns_",
)
_OWN_WORDS_TYPES = frozenset((
    "reason_call", "dair_call", "finding", "self_correction",
    "investigation_narration", "curiosity_probe", "deferred_intent",
    "call_initiated", "work_item",
))


def own_words_entry(entry: dict) -> bool:
    """True when a trace entry carries the analyst's own words rather than
    what a forensic tool produced. Quoting or citing such an entry as
    evidence would let a misremembered command line support itself."""
    if not isinstance(entry, dict):
        return True
    if entry.get("type") != "tool_call":
        return entry.get("type") in _OWN_WORDS_TYPES
    return str(entry.get("cmd") or "").startswith(_OWN_WORDS_CMD_PREFIXES)


# Tools whose output is knowledge about the values the call was given: a
# third party's reputation, registration or resolution, and the sweep of
# the operator's threat context, which lists the values it searched for.
# The output restates the values asked about, so it never shows a value was
# on the system; a lookup grounds what the provider says, and a sweep hit
# names the call a finding cites instead. Pinned tool by tool in the tests
# beside the other two classes.
_EXTERNAL_LOOKUP_CMD_PREFIXES = ("<py>:enrich_", "<py>:search_intel_sweep")


def external_lookup_entry(entry: dict) -> bool:
    """True when a trace entry is a lookup of a value at an outside source."""
    return (isinstance(entry, dict) and entry.get("type") == "tool_call"
            and str(entry.get("cmd") or "").startswith(_EXTERNAL_LOOKUP_CMD_PREFIXES))


def citation_class(entry: dict) -> str:
    """What a cited trace entry can show: ``own_words`` (the run restating
    itself), ``external_lookup`` (what a provider says about a value) or
    ``evidence`` (what a tool read). Only evidence shows that a value was
    present in the case."""
    if own_words_entry(entry):
        return "own_words"
    if external_lookup_entry(entry):
        return "external_lookup"
    return "evidence"


# The evidence table's own labels for evidence that is no machine (a
# firewall export, a mixed folder): never a case host, never a finding's host.
NON_HOST_LABELS = frozenset({"firewall", "other"})


def known_case_hosts(case_dir: str | os.PathLike | None) -> list[str]:
    """Host names this case knows about, for validating host fields."""
    if not case_dir:
        return []
    hosts: list[str] = []
    try:
        from core.evidence_links import load_evidence_links
        data = load_evidence_links(case_dir)
        # The operator's rows, and the evidence layout's when the brief names
        # no host (core.evidence_links.derive_hosts).
        for item in (data.get("links") or data.get("entries") or []) + list(data.get("derived") or []):
            if isinstance(item, dict):
                label = str(item.get("label") or item.get("host") or "")
                if label and label.lower() not in NON_HOST_LABELS and label not in hosts:
                    hosts.append(label)
    except Exception:  # noqa: BLE001
        pass
    return hosts

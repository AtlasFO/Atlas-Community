"""Per-case FTS5 evidence index over full tool output.

Atlas's output cap keeps ~10% of a large tool output in context; the rest
streams to a spill file that nothing searched afterwards. This module makes
the accumulated output queryable: every tool call's FULL text is chunked
into windows, stamped with a best-effort event time, and indexed in a
per-case SQLite FTS5 database at <case>/analysis/evidence_index.db. The
`search` namespace (tools/search_tools.py) exposes it to the analyst, and
every hit carries the originating `call_id` so findings keep Atlas's
citation lineage.

Built on stdlib `sqlite3`. The chunk-into-windows and batch-insert shape of
the ingestion below follows Mulder (Apache-2.0, commit 1246de42,
server/extract_helpers.py), as does the decision to serialise every write
rather than let callers contend; here that is a module lock instead of its
`_WriteQueue`, the same guarantee without a thread. Mulder's SQLAlchemy
CaseDB was deliberately not vendored, and the query sanitiser and timestamp
reader below are Atlas's own — see their own sections.

Concurrency contract: WRITES HAPPEN ONLY IN THE MCP SERVER PROCESS —
core.executor._log_tool for normal tools and tools.jobs.job_collect for
background jobs. tools/jobs_runner.py (a separate process) must never
import this module. WAL + busy_timeout remain as belt-and-braces only.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

# Per-source ingestion cap. bulk_extractor/strings spills reach hundreds of
# MB; 4096-char windows over a 500 MB dump would be ~125k rows for one
# source. Precedent: core/brain/gt_exposure.py caps spill reads at 256 KiB.
MAX_INDEXED_BYTES = int(
    os.environ.get("ATLAS_EVIDENCE_INDEX_MAX_BYTES") or 8_000_000)
# Outputs smaller than this are already fully visible in the agent's context
# window — indexing them is pure noise.
MIN_INDEXED_BYTES = 200

_WINDOW_CHAR_BUDGET = 4096
_INSERT_BATCH_SIZE = 5000

# One writer at a time in this process (the Mulder _WriteQueue guarantee).
_WRITE_LOCK = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    source_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id     INTEGER,
    tool        TEXT,
    source_path TEXT,
    source_hash TEXT,
    line_count  INTEGER,
    byte_count  INTEGER,
    truncated   INTEGER DEFAULT 0,
    ingested_at TEXT
);
CREATE TABLE IF NOT EXISTS windows (
    window_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id  INTEGER NOT NULL REFERENCES sources(source_id),
    line_start INTEGER,
    line_end   INTEGER,
    event_time TEXT,
    raw_text   TEXT
);
CREATE INDEX IF NOT EXISTS ix_windows_source ON windows(source_id);
CREATE INDEX IF NOT EXISTS ix_windows_time ON windows(event_time);
CREATE VIRTUAL TABLE IF NOT EXISTS windows_fts
    USING fts5(raw_text, content=windows, content_rowid=window_id);
"""


# ── DB location / connection ────────────────────────────────────────────────

# The index's file under the trace directory; SQLite keeps its journal
# beside it under the same name plus a suffix (-wal, -shm, -journal).
INDEX_FILE = "evidence_index.db"


def db_path() -> Optional[str]:
    """Index DB path in the active case's analysis/ dir, or None when no
    execution log is configured (no case → nowhere sane to index)."""
    try:
        from core.execution_log import log
        trace_dir = log.trace_dir()
    except Exception:
        return None
    if not trace_dir:
        return None
    path = os.path.join(trace_dir, INDEX_FILE)
    from core.paths import assert_output_safe
    assert_output_safe(path)
    return path


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(_SCHEMA)
    return conn


# ── Query sanitising ────────────────────────────────────────────────────────
# A query reaches this module from a model, and FTS5 is unforgiving: a bare
# `spinlock.exe` is a syntax error, not a search for a filename. The job is to
# hand SQLite something it will parse while keeping the operators the caller
# meant.
#
# The pass below scans the query into typed pieces and renders each by its
# type, rather than testing each whitespace token for special characters. The
# difference is not stylistic: a scanner sees a quote that never closes and a
# trailing operator, both of which a per-token test cannot, and both of which
# a model produces often enough to matter.

# FTS5 spells a proximity search NEAR(a b, 3); a bare "NEAR/3" is not its
# syntax and is quoted like any other term with a slash in it.
_OPERATORS = frozenset({"AND", "OR", "NOT", "NEAR"})
# An FTS5 bareword (its tokenizer grammar): ASCII letters, digits and "_",
# any non-ASCII character and 0x1A, with an optional "*" making it a prefix
# query. Every other character is syntax or an error ("#", "@", "%", ...),
# so a term that is not one bareword is quoted as a phrase, which FTS5
# always accepts.
_BAREWORD_RE = re.compile("[A-Za-z0-9_\x1a\x80-\U0010ffff]+\\*?")
_SCAN = re.compile(r'"(?P<phrase>[^"]*)"?|(?P<bare>\S+)')


def _scan_query(query: str):
    """Yield ``(kind, text)`` for each piece: phrase, operator or term.

    A phrase keeps whatever it contains, including the spaces that are the
    reason it was quoted. A quote that is never closed still yields a phrase,
    which is the reading that loses the least of what the caller wrote.
    """
    for m in _SCAN.finditer(query):
        phrase = m.group("phrase")
        if phrase is not None:
            # An empty phrase is kept: FTS5 accepts it and matches nothing,
            # which is the answer the caller asked for.
            yield "phrase", phrase
            continue
        bare = m.group("bare")
        if bare in _OPERATORS:
            yield "operator", bare
        else:
            yield "term", bare


def _sanitize_fts5_query(query: str) -> str:
    """``query`` in a form FTS5 will parse, meaning preserved where possible.

    A pipe is read as OR. Models write regex-style alternation constantly, and
    FTS5 has no pipe operator at all, so the alternative to translating it is
    a syntax error on a query whose intent was never in doubt.
    """
    text = str(query or "")
    if "|" in text:
        parts = [seg.strip() for seg in text.replace("\\|", "|").split("|")]
        text = " OR ".join(seg for seg in parts if seg)

    out: list[str] = []
    for kind, piece in _scan_query(text):
        if kind == "phrase":
            out.append('"' + piece.replace('"', '""') + '"')
        elif kind == "operator":
            out.append(piece)
        elif not _BAREWORD_RE.fullmatch(piece):
            out.append('"' + piece.replace('"', '""') + '"')
        else:
            out.append(piece)

    # An expression cannot begin or end on a binary operator; FTS5 rejects the
    # whole query for it, and a model that ends on "AND" meant the terms.
    while out and out[0] in _OPERATORS:
        out.pop(0)
    while out and out[-1] in _OPERATORS:
        out.pop()
    return " ".join(out)


# ── Timestamp reading ───────────────────────────────────────────────────────
# One table of written time forms (_TIME_FORMS), read by the index
# (_parse_timestamp: the first form found in the window, in this order of
# trust, is the window's time) and by both sides of the row check
# (written_minutes: every moment of every dated form). The order: an ISO-8601
# moment (converted to UTC when it states an offset), a syslog line (no year,
# so the caller supplies one), a US-ordered date as Plaso and US-locale
# exports write it (one- or two-digit month and day, 24-hour or AM/PM clock);
# then an ISO moment to the minute and a slashed year-first moment, after the
# others so a text that one of them reads keeps that reading; then, last for
# the same reason, a US-ordered moment to the minute, the forms that write
# the month as a name (day first as mail headers do, C asctime, month first
# as people and mail clients do, day-month-year joined by "/" or "-" as web
# access logs write it) and a dotted date, day first.

# The zone a moment written to the minute may carry: "Z" or a "+" offset
# within +14:00 (a "-" after a minute begins a span's end). Shared with
# core.incident_window's statement reader.
MINUTE_ZONE = r"(Z|\+(?:0\d|1[0-4]):?[0-5]\d(?![:\d]))?"

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


# Between a date and its clock: blanks, a "," before them and an "at" after
# them allowed ("May 17, 2031 at 1:42 PM", "2031-05-17, 13:42"). Every
# separator of a form stays on one line: a date that ends a line (a field of
# its own, a finding's last words before the cited evidence) never takes
# the clock that begins the next. The pieces below are written in upper
# case and compiled without regard to case.
_JOIN = r",?[ \t]+(?:AT[ \t]+)?"
_ISO_JOIN = r"(?:T|,?[ \t]+(?:AT[ \t]+)?)"
_HM = r"(?P<hour>\d{1,2}):(?P<minute>\d{2})"
_SEC = r":(?P<second>\d{2})(?:\.\d+)?"
# A clock to the second or to the minute; a minute that goes on with ":" or
# a digit is neither (a cut second, a longer run).
_CLOCK = _HM + r"(?:" + _SEC + r"|(?![:\d]))"
# The 12-hour marker of a clock, after any blanks on its line (a padded
# column): AM or PM, plain or dotted ("1:42 PM", "1:42  p.m."). Every form
# reads it, the ISO ones included. A lone "a" or "p" glued to the clock
# ("1:42p") is a marker this reader does not read: that clock is no moment,
# never its bare hour. A word that only begins like a marker ("13:42:07
# Amcache") is a word, and the clock reads as written; so is a name that
# begins with one and goes on past a joiner ("pm-powersave.log",
# "AM_Setup.exe"): after the M stands no letter, digit or "_", and no ".",
# "-", "/" or "\" with a letter or "_" behind it. Known limit: a marker a
# dot glues to the next sentence ("1:42 PM.Then") reads as a name.
# MARKER_END is that guard, shared with the CSV cross product's clock
# (tools/_gates/citation_support._CLOCK_RE); patterns using it take re.I.
MARKER_END = r"(?![A-Z0-9_]|[./\\-][A-Z_])"
_MARKER = r"(?:[ \t]*(?P<marker>[AP](?:\.[ \t]?)?M)" + MARKER_END + r"\.?)?(?![AP]\b)"
# The offset of a month-name moment stands after a space, as mail headers
# write it ("13:42 -0400"); a "-" glued to the clock begins a span's end.
_OFFSET = r"(?:[ \t](?P<zone>[+-](?:0\d|1[0-4]):?[0-5]\d)(?![:\d]))?"
# A month by its English name, abbreviated or whole, a dot allowed ("Mar",
# "Sept.", "September"); never a longer word that begins with one. The
# names are the formats' own (RFC 2822, C asctime, US-locale exports), not
# case knowledge. The first-letter look-ahead spares the alternation at
# every character that begins no month. MONTH_NAME is the name alone, no
# group, shared with the claim's date stripper
# (tools/_gates/citation_support._DATE_PART_RE); patterns using it take re.I.
MONTH_NAME = (r"(?:JAN(?:UARY)?|FEB(?:RUARY)?|MAR(?:CH)?|APR(?:IL)?|MAY|JUNE?|JULY?|AUG(?:UST)?"
              r"|SEP(?:T(?:EMBER)?)?|OCT(?:OBER)?|NOV(?:EMBER)?|DEC(?:EMBER)?)(?![A-Z])")
_MONTH = r"(?=[JFMASOND])(?<![A-Z])(?P<name>" + MONTH_NAME + r")\.?"
_DAY = r"(?P<day>\d{1,2})(?:ST|ND|RD|TH)?"
_US_DATE = r"(?<!\d)(?P<mon>\d{1,2})/(?P<day>\d{1,2})/(?P<year>\d{4})"


def _offset(zone: Optional[str]) -> timedelta:
    """What a stated offset ("Z", "+02:00", "-0500") puts a moment ahead of UTC."""
    zone = (zone or "").strip()
    if not zone or zone.upper() == "Z":
        return timedelta(0)
    digits = zone[1:].replace(":", "")
    return (-1 if zone[0] == "-" else 1) * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))


def _hour24(hour: int, marker: Optional[str]) -> int:
    """The hour of a clock in 24 hours: a 12-hour marker reads 1 to 12 only
    (a clock it cannot be, "13:42 PM", is no moment)."""
    if not marker:
        return hour
    if not 1 <= hour <= 12:
        raise ValueError("a 12-hour clock reads 1 to 12")
    return hour % 12 + (12 if marker[:1].upper() == "P" else 0)


def _read_iso(m: re.Match, _year: Optional[int], utc: bool = True) -> datetime:
    """The moment as written, or converted to UTC when the text states an
    offset ("Z", "+02:00", "-0500"); a time without an offset stays as
    written, since its zone is unknown. A one-digit hour and a 12-hour
    marker read as in the other forms ("2031-05-17 1:42:07 PM", a locale
    that writes the date year first and the clock in 12 hours).
    Sub-second digits are dropped. ``utc=False`` gives the moment as
    written whatever the offset."""
    clock = m.group(2) if m.group(2)[2:3] == ":" else "0" + m.group(2)
    moment = datetime.fromisoformat(f"{m.group(1)} {clock}".replace("/", "-"))
    moment = moment.replace(hour=_hour24(moment.hour, m.groupdict().get("marker")))
    return moment - _offset(m.group(3)) if utc else moment


def _read_syslog(m: re.Match, year, utc: bool = True) -> datetime:
    """A month-day-clock form names no year: with none known it is no
    moment (ValueError, skipped), never one in the year the run happens to
    be in. ``year`` is the evidence file's modification date (evidence_date)
    or a year the text states (year_hint), as index_output passes it. A log
    never carries a time after its file's last write: a month-day that
    falls after the modification date's month-day belongs to the year
    before (a December log read in January included). Ceilings: an evidence
    file staged without its own mtime carries the staging date, and the
    staging year wins where the text states none; an evidence image's mtime
    is its acquisition date, later than the log lines inside it, so a log
    older than a year inside an image takes the image's year (its
    acquisition, never the run's year)."""
    month, day, hour, minute, second = m.groups()
    if not year:
        raise ValueError("a yearless form is no moment")
    if isinstance(year, date):
        y = year.year - (1 if (_MONTHS[month], int(day)) > (year.month, year.day) else 0)
    else:
        y = int(year)
    return datetime(year=y, month=_MONTHS[month], day=int(day), hour=int(hour),
                    minute=int(minute), second=int(second))


# A full-dated form in a text: the year the yearless forms in the same text
# belong to, when the text states exactly one. An FTP listing writes the
# age-old rows with a year beside the recent ones with a clock; a tool
# banner's ctime form ("Tue Jun 03 08:41:19 2031") is not a dated record and
# names no year for the records; a text that states two years (a
# certificate's validity beside a listing) names none.
_YEAR_HINT_RE = re.compile(
    r"(?<!\d)(?P<iso>\d{4})-\d{2}-\d{2}(?!\d)"
    r"|(?<![\d/])(?P<yf>\d{4})/\d{2}/\d{2}(?![\d/])"
    r"|(?<!\d)\d{1,2}/\d{1,2}/(?P<us>\d{4})(?!\d)"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+(?P<md>\d{4})\b")


def year_hint(text: str) -> Optional[int]:
    """The one year the full-dated forms of ``text`` state, or None when
    they state none or more than one."""
    years = {int(next(v for v in m.groups() if v)) for m in _YEAR_HINT_RE.finditer(text or "")}
    years = {y for y in years if 1970 <= y <= 2100}
    return years.pop() if len(years) == 1 else None


def evidence_date(tokens) -> Optional[date]:
    """The newest modification date among the evidence files ``tokens`` name
    (paths under the case's evidence/ or mnt/ that exist), or None. An
    export carries the run's date and says nothing; the evidence file keeps
    the date it was acquired with (see _read_syslog for the staged copy)."""
    path = db_path()
    if not path:
        return None
    root = os.path.dirname(os.path.dirname(path))
    roots = [os.path.join(root, "evidence"), os.path.join(root, "mnt")]
    roots += [os.path.realpath(r) for r in list(roots)]
    best: Optional[date] = None
    for tok in tokens or ():
        tok = str(tok or "").strip().strip("'\"")
        if not tok:
            continue
        absolute = os.path.normpath(tok if os.path.isabs(tok) else os.path.join(root, tok))
        forms = (absolute, os.path.realpath(absolute))
        if not any(f == r or f.startswith(r.rstrip(os.sep) + os.sep) for f in forms for r in roots):
            continue
        try:
            when = datetime.fromtimestamp(os.stat(absolute).st_mtime, timezone.utc).date()
        except OSError:
            continue
        best = when if best is None or when > best else best
    return best


def _read_written(m: re.Match, _year: Optional[int], utc: bool = True) -> datetime:
    """A date written with its year, month by number (US order, as Plaso and
    US-locale exports write it) or by name, and a clock: a 12-hour clock
    ("10:16:00 PM", Windows Event Viewer and many SIEM exports) is read into
    24 hours, a stated offset converts to UTC unless ``utc=False``.
    A dotted numeric date reads day first (DD.MM.YYYY), as every locale
    that writes dots orders it. Ceilings: a day-first numeric date written
    with slashes (DD/MM/YYYY) reads as month first, or is skipped when its
    day exceeds 12; a zone written as a name ("EST") is
    not read, the clock counts as written; a clock written before its date
    ("1:42 PM on 5/17/2031") is no moment."""
    g = m.groupdict()
    month = _MONTHS[g["name"][:3].title()] if "name" in g else int(g["mon"])
    hour = _hour24(int(g["hour"]), g.get("marker"))
    moment = datetime(int(g["year"]), month, int(g["day"]), hour, int(g["minute"]), int(g.get("second") or 0))
    return moment - _offset(g.get("zone")) if utc else moment


# The ISO offset follows the entity extractor's rule: within +-14:00 and
# never followed by ":" or a digit, so a seconds range ("10:16:00-10:48:00")
# is not read as a moment with an offset. After seconds a numeric offset
# may stand after one blank, as stat, ls --full-time and git --date=iso
# write it ("2031-05-17 13:42:07.123456789 +0200"). The ISO forms group
# date, clock and zone by position (MINUTE_ZONE is shared unnamed), their
# marker by name; the others all by name.
_SECOND_ZONE = r"(Z|[ \t]?[+-](?:0\d|1[0-4]):?[0-5]\d(?![:\d]))?"
# What a text must hold before a form is searched in it (the cost of a row
# that states no time): every form holds a clock, and the forms that name
# the month are searched only where a month abbreviation stands, written in
# one case or capitalised.
_CLOCK_SHAPE_RE = re.compile(r"\d:\d\d")
_MONTH_NAME_RE = re.compile("|".join(f"{m}|{m.upper()}|{m.lower()}" for m in _MONTHS))
_TIME_FORMS = (
    (re.compile(r"(\d{4}-\d{2}-\d{2})" + _ISO_JOIN + r"(\d{1,2}:\d{2}:\d{2})(?:\.\d+)?" + _SECOND_ZONE + _MARKER,
                re.I), _read_iso),
    # A year after the clock makes the line another form (asctime, below),
    # which states its own year. The stamp stays on one line.
    (re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
                r"[ \t]+(\d{1,2})[ \t]+(\d{2}):(\d{2}):(\d{2})(?![ \t]+\d{4}\b)"), _read_syslog),
    (re.compile(_US_DATE + _JOIN + _HM + _SEC + _MARKER, re.I), _read_written),
    # An ISO moment to the minute ("2031-03-10 14:02", "...T14:02Z"), as
    # people and many reports write it; last, so a text with a moment to the
    # second keeps its second reading. After a minute only "Z" or a "+" offset is a
    # zone: "09:00-10:30" is a span whose end is not read, never a negative
    # offset (logs that carry zones write seconds).
    (re.compile(r"(\d{4}-\d{2}-\d{2})" + _ISO_JOIN + r"(\d{1,2}:\d{2})(?![:\d])" + MINUTE_ZONE + _MARKER, re.I),
     _read_iso),
    # Year first with slashes, as vendor and appliance logs write it: year
    # first leaves no day-month doubt. Same zone rules as the ISO forms.
    (re.compile(r"(?<![\d/])(\d{4}/\d{2}/\d{2})" + _ISO_JOIN + r"(\d{1,2}:\d{2}:\d{2})(?:\.\d+)?" + _SECOND_ZONE
                + _MARKER, re.I), _read_iso),
    (re.compile(r"(?<![\d/])(\d{4}/\d{2}/\d{2})" + _ISO_JOIN + r"(\d{1,2}:\d{2})(?![:\d])" + MINUTE_ZONE + _MARKER,
                re.I), _read_iso),
    # A US-ordered moment to the minute ("5/17/2031 1:42 PM"), as Windows
    # prints a short time.
    (re.compile(_US_DATE + _JOIN + _HM + r"(?![:\d])" + _MARKER, re.I), _read_written),
    # The month as a name. Day first, as a mail header writes it ("Tue, 04
    # Mar 2031 09:12:44 -0400"); C asctime with or without its weekday
    # ("Tue Mar  4 09:12:44 2031", a certificate's "May 17 13:42:01 2031
    # GMT"), always to the second, so a listing's "Mar  4 09:12 2031" (a
    # file named like a year) is no moment; month first with the year before
    # the clock ("May 17, 2031 1:42 PM", "Mar 04 2031 10:15:30"). Ceiling:
    # an asctime clock followed by a four-digit count reads that count as
    # its year.
    (re.compile(r"(?<![\d.:])" + _DAY + r"[ \t]+" + _MONTH + r",?[ \t]+(?P<year>\d{4})" + _JOIN + _CLOCK + _MARKER
                + _OFFSET, re.I), _read_written),
    (re.compile(_MONTH + r"[ \t]+(?P<day>\d{1,2})[ \t]+" + _HM + _SEC + r"[ \t]+(?P<year>\d{4})\b", re.I),
     _read_written),
    (re.compile(_MONTH + r"[ \t]+" + _DAY + r",?[ \t]+(?P<year>\d{4})" + _JOIN + _CLOCK + _MARKER + _OFFSET, re.I),
     _read_written),
    # Day, month name and year joined by "/" or "-": the web server access
    # log stamp (Common Log Format, "[04/Mar/2031:09:12:44 -0400]", a ":"
    # before the clock) and DD-Mon-YYYY ("17-May-2031 13:42:07").
    (re.compile(r"(?<![\d.:/-])(?P<day>\d{1,2})(?P<sep>[/-])" + _MONTH + r"(?P=sep)(?P<year>\d{4})(?::|" + _JOIN
                + r")" + _CLOCK + _MARKER + _OFFSET, re.I), _read_written),
    # A dotted date, day first ("17.05.2031 13:42:07"), as German, Russian,
    # Polish and the other locales that write dots order it. The year is
    # 19xx or 20xx, so a dotted version run before a clock ("6.1.7601
    # 13:42") is no date.
    (re.compile(r"(?<![\d.])(?P<day>\d{1,2})\.(?P<mon>\d{1,2})\.(?P<year>(?:19|20)\d{2})" + _JOIN + _CLOCK
                + _MARKER + _OFFSET, re.I), _read_written),
)


_NAMELESS_FORMS = tuple((p, r) for p, r in _TIME_FORMS if r is not _read_syslog and "name" not in p.groupindex)


def _forms(text: str) -> tuple:
    """The forms of _TIME_FORMS that can read ``text``, in their order."""
    if ":" not in text or not _CLOCK_SHAPE_RE.search(text):
        return ()
    return _TIME_FORMS if _MONTH_NAME_RE.search(text) else _NAMELESS_FORMS


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def _parse_timestamp(text: str,
                     reference_year: Optional[int] = None) -> Optional[str]:
    """The first moment ``text`` states, as an ISO-8601 string, or None.

    ISO-8601 sorts as a string, which is why it is what goes in the column:
    a range query over the index is a string comparison. A form that matches
    but names an impossible date (month 13, second 99), or a moment whose
    UTC time no datetime holds (year 1 east of UTC, year 9999 west of it),
    is skipped rather than raised.
    """
    for pattern, read in _forms(text):
        m = pattern.search(text)
        if not m:
            continue
        try:
            return _iso(read(m, reference_year))
        except (ValueError, OverflowError):
            continue
    return None


def _written_spans(text: str):
    """``(start, end, utc, written)`` of every moment a dated form of
    _TIME_FORMS reads in ``text``: in UTC when the text states an offset and
    as written; one moment twice when it states none. The yearless form is
    no moment here, no caller holds its year."""
    for pattern, read in _forms(text):
        if read is _read_syslog:
            continue
        for m in pattern.finditer(text):
            try:
                yield m.start(), m.end(), read(m, None), read(m, None, utc=False)
            except (ValueError, OverflowError):
                continue


def written_minutes(text: str) -> set[tuple[str, str]]:
    """``{(utc, written)}``: the minutes ``text`` states in any dated form,
    each as "YYYY-MM-DD HH:MM". The one reader of written times for the row
    check: a claim is held to its UTC minute, a row states both."""
    return {(utc.isoformat(" ")[:16], written.isoformat(" ")[:16])
            for _start, _end, utc, written in _written_spans(text or "")}


def strip_written(text: str) -> str:
    """``text`` with every moment written_minutes reads replaced by a
    space: what is left holds no part of a dated time (a year, a clock)."""
    out, at = [], 0
    for start, end in sorted((s, e) for s, e, _utc, _written in _written_spans(text or "")):
        out.append(text[at:start])
        at = max(at, end)
    return " ".join(out + [(text or "")[at:]])


# ── Ingestion ────────────────────────────────────────────────────────────────

def index_output(call_id: int, tool: str, text: str,
                 source_path: str = "", reference_year=None) -> dict:
    """Chunk `text` into windows and index it under the given call_id.

    A window's event_time is the first moment its text states. A form that
    names no year (syslog, an FTP listing's recent rows) takes
    ``reference_year`` first (the caller's evidence_date of the files the
    call read, with the year-before rule of _read_syslog), else the one year
    the whole text states (year_hint), else no time at all; never the year
    the run happens in.

    Returns a summary dict; raises on DB errors (callers hook this in
    best-effort try/except — indexing must never fail a tool call).
    """
    path = db_path()
    if path is None:
        return {"status": "no_case", "windows_indexed": 0}
    if not text or len(text) < MIN_INDEXED_BYTES:
        return {"status": "skipped_small", "windows_indexed": 0}

    truncated = len(text) > MAX_INDEXED_BYTES
    if truncated:
        text = text[:MAX_INDEXED_BYTES]
    year = reference_year or year_hint(text)

    line_count = text.count("\n") + 1
    source_hash = ("blake2b:" + hashlib.blake2b(
        text.encode("utf-8", errors="replace"), digest_size=32).hexdigest())

    with _WRITE_LOCK:
        conn = _connect(path)
        try:
            cur = conn.execute(
                "INSERT INTO sources (call_id, tool, source_path, "
                "source_hash, line_count, byte_count, truncated, "
                "ingested_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (call_id, tool, source_path, source_hash, line_count,
                 len(text), int(truncated),
                 time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
            source_id = cur.lastrowid

            batch: list[tuple] = []
            lines_before = 0
            for offset in range(0, len(text), _WINDOW_CHAR_BUDGET):
                chunk = text[offset:offset + _WINDOW_CHAR_BUDGET]
                lines_in_chunk = chunk.count("\n")
                if chunk.strip():
                    batch.append((source_id, lines_before + 1,
                                  lines_before + lines_in_chunk + 1,
                                  _parse_timestamp(chunk, year), chunk))
                lines_before += lines_in_chunk
                if len(batch) >= _INSERT_BATCH_SIZE:
                    _insert_windows(conn, batch)
                    batch = []
            if batch:
                _insert_windows(conn, batch)
            conn.commit()
            windows = conn.execute(
                "SELECT count(*) FROM windows WHERE source_id = ?",
                (source_id,)).fetchone()[0]
        finally:
            conn.close()

    return {"status": "indexed", "source_id": source_id,
            "windows_indexed": windows, "line_count": line_count,
            "truncated": truncated}


def _insert_windows(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    """Insert a window batch plus its FTS rows (external-content FTS5 tables
    are not populated automatically)."""
    for row in batch:
        cur = conn.execute(
            "INSERT INTO windows (source_id, line_start, line_end, "
            "event_time, raw_text) VALUES (?, ?, ?, ?, ?)", row)
        conn.execute(
            "INSERT INTO windows_fts (rowid, raw_text) VALUES (?, ?)",
            (cur.lastrowid, row[4]))


# ── Search ───────────────────────────────────────────────────────────────────

def search(query: str, tool: Optional[str] = None,
           time_start: Optional[str] = None, time_end: Optional[str] = None,
           max_results: int = 100) -> dict:
    """Full-text search over all indexed tool output.

    Supports terms (`spinlock.exe`), phrases (`"brute force"`), boolean
    (`4624 AND logon`) and pipe-alternatives (`cmd|powershell`). Results
    are relevance-ranked and carry the originating call_id.
    """
    path = db_path()
    if path is None or not os.path.exists(path):
        return {"success": False, "results": [],
                "error": "no evidence index for this case yet — it fills "
                         "as tools run"}
    sanitized = _sanitize_fts5_query(query or "")
    if not sanitized.strip():
        return {"success": False, "results": [], "error": "empty query"}

    sql = (
        "SELECT s.call_id, s.tool, s.source_path, w.line_start, "
        "w.line_end, w.event_time, "
        "snippet(windows_fts, 0, '>>', '<<', ' … ', 32) "
        "FROM windows_fts "
        "JOIN windows w ON w.window_id = windows_fts.rowid "
        "JOIN sources s ON s.source_id = w.source_id "
        "WHERE windows_fts MATCH ?")
    params: list[Any] = [sanitized]
    if tool:
        sql += " AND s.tool = ?"
        params.append(tool)
    if time_start:
        sql += " AND w.event_time >= ?"
        params.append(time_start)
    if time_end:
        sql += " AND w.event_time <= ?"
        params.append(time_end)
    sql += " ORDER BY rank LIMIT ?"
    limit = max(1, min(int(max_results), 500))
    params.append(limit)

    conn = _connect(path)
    try:
        rows = conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError as e:
        return {"success": False, "results": [],
                "error": f"FTS query error: {e}",
                "sanitized_query": sanitized}
    finally:
        conn.close()

    results = [{"call_id": r[0], "tool": r[1], "source_path": r[2],
                "line_start": r[3], "line_end": r[4], "event_time": r[5],
                "snippet": r[6]} for r in rows]
    # A result that fills the limit may have more matches behind it: say so,
    # so no reader takes the rows for all there are.
    return {"success": True, "query": sanitized, "results": results,
            "result_count": len(results), "hit_cap_reached": len(results) >= limit}


def find_in_calls(query: str, call_ids: list[int], *, limit: int = 50) -> list[tuple[int, str]]:
    """Windows of the given calls' output that match ``query``, each joined
    with the next window of the same source (windows do not overlap, so a
    value can straddle two). A hit here is a location to confirm on the
    text, not a proof: the tokenizer splits on dots and slashes."""
    path = db_path()
    ids = [int(c) for c in call_ids if str(c).strip().lstrip("-").isdigit()]
    if path is None or not os.path.exists(path) or not ids:
        return []
    sanitized = _sanitize_fts5_query(query or "")
    if not sanitized.strip():
        return []
    marks = ",".join("?" for _ in ids)
    sql = (
        "SELECT s.call_id, w.window_id, w.source_id, w.raw_text FROM windows_fts "
        "JOIN windows w ON w.window_id = windows_fts.rowid "
        "JOIN sources s ON s.source_id = w.source_id "
        f"WHERE windows_fts MATCH ? AND s.call_id IN ({marks}) ORDER BY rank LIMIT ?")
    conn = _connect(path)
    try:
        try:
            rows = conn.execute(sql, [sanitized, *ids, max(1, min(int(limit), 500))]).fetchall()
        except sqlite3.OperationalError:
            return []
        out = []
        for call_id, window_id, source_id, text in rows:
            nxt = conn.execute(
                "SELECT raw_text FROM windows WHERE source_id = ? AND window_id > ? "
                "ORDER BY window_id LIMIT 1", (source_id, window_id)).fetchone()
            out.append((int(call_id), (text or "") + (nxt[0] if nxt and nxt[0] else "")))
        return out
    finally:
        conn.close()


def indexed_call_ids() -> set[int]:
    """The call ids whose output the index holds (whole or cut at
    MAX_INDEXED_BYTES), so a reader knows which spills it must scan itself."""
    path = db_path()
    if path is None or not os.path.exists(path):
        return set()
    conn = _connect(path)
    try:
        try:
            rows = conn.execute("SELECT DISTINCT call_id FROM sources").fetchall()
        except sqlite3.OperationalError:
            return set()
        return {int(r[0]) for r in rows if r[0] is not None}
    finally:
        conn.close()


def find_windows(query: str, *, limit: int = 200) -> list[tuple[int, str, str]]:
    """``(call_id, tool, text)`` for every indexed window matching
    ``query``, each joined with the next window of its source, as
    find_in_calls does for a set of calls. A hit is a location to confirm
    on the text, not a proof."""
    path = db_path()
    if path is None or not os.path.exists(path):
        return []
    sanitized = _sanitize_fts5_query(query or "")
    if not sanitized.strip():
        return []
    sql = ("SELECT s.call_id, s.tool, w.window_id, w.source_id, w.raw_text FROM windows_fts "
           "JOIN windows w ON w.window_id = windows_fts.rowid "
           "JOIN sources s ON s.source_id = w.source_id "
           "WHERE windows_fts MATCH ? ORDER BY rank LIMIT ?")
    conn = _connect(path)
    try:
        try:
            rows = conn.execute(sql, [sanitized, max(1, min(int(limit), 2000))]).fetchall()
        except sqlite3.OperationalError:
            return []
        out = []
        for call_id, tool, window_id, source_id, text in rows:
            nxt = conn.execute(
                "SELECT raw_text FROM windows WHERE source_id = ? AND window_id > ? "
                "ORDER BY window_id LIMIT 1", (source_id, window_id)).fetchone()
            out.append((int(call_id), str(tool or ""), (text or "") + (nxt[0] if nxt and nxt[0] else "")))
        return out
    finally:
        conn.close()


def stats() -> dict:
    """Index size summary (sources/windows counts, per-tool breakdown)."""
    path = db_path()
    if path is None or not os.path.exists(path):
        return {"success": True, "sources": 0, "windows": 0, "tools": {}}
    conn = _connect(path)
    try:
        sources = conn.execute("SELECT count(*) FROM sources").fetchone()[0]
        windows = conn.execute("SELECT count(*) FROM windows").fetchone()[0]
        tools = dict(conn.execute(
            "SELECT tool, count(*) FROM sources GROUP BY tool "
            "ORDER BY count(*) DESC").fetchall())
    finally:
        conn.close()
    return {"success": True, "db_path": path, "sources": sources,
            "windows": windows, "tools": tools}

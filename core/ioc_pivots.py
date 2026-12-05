"""IOC pivot ledger — every new indicator re-opens the evidence.

The problem this exists to solve
================================
An investigation that finds a new indicator half-way through has, at that
moment, *already looked at* most of its evidence — but it looked with older
questions. A username discovered in a registry hive at turn 40 was not a
search term when the event logs were triaged at turn 12. Nothing in the loop
noticed, so the run closed with the indicator never carried back across the
material that could corroborate it.

The rule this module encodes is deliberately general — it is not a per-case
script, and it names no case principal, host or filename:

    every indicator that appears in a belief must be searched for in every
    *relevant, available* evidence source, and stays an open obligation
    until it has been.

Relevance is computed, not written down per case: an indicator's **type**
(from ``core.entities``) is crossed with an evidence source's **class**
(derived from its own path). A new external IP re-opens the network logs; a
new account re-opens the event logs, registry hives and auth logs; a new
host re-opens *other* hosts' material, which is what makes cross-host
correlation happen at all. Whatever evidence a case actually has is what
gets re-searched — nothing more, nothing less.

Storage: ``<case>/.atlas/ioc_pivots.json``. Open pivots are surfaced as
investigation obligations (they block ``complete``) and as a loop nudge
listing the concrete searches still owed, so the model does the work rather
than being told it failed at the end.

The rule above, the obligation and the nudge hold with the estate count off
(ATLAS_ESTATE_COUNT=0, ``core.deferred_intents.estate_count_on``). Under the
estate count, the default, nothing is owed: ``refresh_pivots`` keeps each
indicator (from a belief, the brief or the threat context) with its counts
across every host's tables and the calls that showed its rows, builds no
target, and ``open_pivots`` is empty, so there is neither the nudge nor the
obligation. The counts reach the model as [estate counts] (``count_lines``,
sent by ``agent.loop``) and Evidence Gaps names the rows counted but never
shown (``gap_lines``). This paragraph is the one statement of both states;
the modules that seed or read the ledger point here.

A source that cannot be examined is not owed a search. That verdict is the
coverage ledger's (``coverage.mark_blocked``, after a real attempt, with the
reason); the pivot ledger reads it on every refresh rather than keeping a
second verb for the same fact.
"""
from __future__ import annotations

import functools
import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = "1.0"

# Caps keep the (indicator x source) matrix bounded on estate-sized cases.
# Both are generous relative to a real case and exist only so a pathological
# trace cannot explode the ledger.
MAX_PIVOTS = 40
MAX_TARGETS_PER_PIVOT = 12

# The origin of an indicator the analyst named in CASE.md.
from core.case_knowledge import ORIGIN as _ANALYST_ORIGIN  # noqa: E402

# ── evidence source classes ──────────────────────────────────────────────
#
# Classified from the source's own path, so a case gets the classes its
# evidence actually warrants. A source may hold several classes (an
# EvtxECmd CSV is both eventlog and tabular). Each class has a structural
# pattern (extensions, fixed file and directory names, $-prefixed NTFS
# files) and words that must be a whole part of the path, split at / _ - .
# and spaces with camelCase kept whole: "ProfileList" is not a file list,
# "FileList" is.
_CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("eventlog", re.compile(r"(?i)(\.evtx$|\.evt$|/winevt/)"),
     frozenset({"evtxecmd", "evtexport", "hayabusa", "chainsaw", "evtx", "eventlog",
                "eventlogs"})),
    ("network", re.compile(r"(?i)(conn\.log|\.pcap(ng)?$)"),
     frozenset({"firewall", "fw", "fwlog", "proxy", "squid", "dns", "netflow", "zeek",
                "suricata", "traffic", "vpn", "pcap", "pcapng"})),
    ("registry", re.compile(
        r"(?i)(ntuser\.dat|usrclass\.dat|/system$|/software$|/sam$|/security$|\.hve$)"),
     frozenset({"regripper", "recmd", "amcache", "shimcache", "syscache"})),
    ("filesystem", re.compile(r"(?i)(\$mft|\$usnjrnl|\$logfile|\.pf$)"),
     frozenset({"usnjrnl", "bodyfile", "mactime", "fls", "filelist", "prefetch", "lnk",
                "jumplist", "jumplists", "srum", "mft", "mftecmd"})),
    ("auth", re.compile(r"(?i)(auth\.log|secure$|wtmp|btmp|lastlog|sudo\.log)"),
     frozenset({"sshd", "login", "logins", "logon", "logons", "auth"})),
    # Every segment of a split image is a container: EnCase .E01-.E99 and
    # .Ex01-.Ex99, SMART .s01-.s99. A raw split (.001) is left out: a
    # rotated log has the same shape.
    ("disk", re.compile(r"(?i)\.(vmdk|e\d\d|ex\d\d|s\d\d|aff4?|vhdx?|dd|raw|img|bin)$"),
     frozenset()),
    # A super-timeline merges every source: relevant to every indicator.
    ("timeline", re.compile(r"(?!)"),
     frozenset({"plaso", "psort", "l2t", "supertimeline", "timeline"})),
)
_NAME_PART_SPLIT = re.compile(r"[/_\-.\s]+")

# Indicator type -> evidence classes worth re-searching for it. The left
# side is core.entities' vocabulary; the right side is the class vocabulary
# above. This is the one policy table in the module, and it is about
# *forensic kinds*, not about any particular case.
_RELEVANCE: dict[str, tuple[str, ...]] = {
    "ip": ("network", "eventlog", "auth", "timeline", "generic"),
    "url": ("network", "eventlog", "timeline", "generic"),
    "domain": ("network", "eventlog", "timeline", "generic"),
    "email": ("network", "timeline", "generic"),
    "account": ("eventlog", "registry", "auth", "filesystem", "timeline", "generic"),
    "user": ("eventlog", "registry", "auth", "filesystem", "timeline", "generic"),
    "host": ("eventlog", "network", "auth", "registry", "timeline", "generic"),
    "file": ("filesystem", "eventlog", "registry", "timeline", "generic"),
    "path": ("filesystem", "eventlog", "registry", "timeline", "generic"),
    "reg": ("registry", "eventlog", "timeline", "generic"),
    "md5": ("filesystem", "timeline", "generic"),
    "sha1": ("filesystem", "timeline", "generic"),
    "sha256": ("filesystem", "timeline", "generic"),
}

# A derived table (under analysis/ or exports/) that no class fits is owed a
# search for an indicator only when it holds one of the indicator's search
# terms (_table_holds): a table of unknown content may hold anything, but a
# parser's many per-key tables must not each become a search every
# indicator owes. The check is the literal search the model would run, on
# the model's own indicator; it decides which tables the model is sent to,
# never what a search found.
from core.indicators import _FILE_TERMS as _TABLE_TERMS  # noqa: E402  (one cache for the byte scan)

# Indicator types that are never worth pivoting on: too generic to narrow a
# search, or an artifact of prose rather than an indicator.
_NON_PIVOT_TYPES = frozenset({"ts", "cve", "technique", "flag", "hex"})

# A raw disk image is a *container*, not something you grep for an
# indicator — its contents become sources once extracted.
_CONTAINER_CLASSES = frozenset({"disk"})

_LOOPBACK_IP_RE = re.compile(r"^(?:0\.|127\.|255\.)")
# Multicast, link-local and broadcast addresses: every capture carries them,
# none is anyone's infrastructure. Nor is an address of the form a.0.0.0: a
# /8 network identifier names no endpoint (and is the shape of a version
# string, "15.0.0.0"). IPv6 too: link-local fe80::/10 and multicast ff00::/8.
_NON_ROUTABLE_IP_RE = re.compile(r"(?i)^(?:169\.254\.|22[4-9]\.|23\d\.|fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:)"
                                 r"|\.255$|\.0\.0\.0$")
# RFC 1918 space, and its IPv6 twin, unique local fc00::/7: an address that
# recurs unrecorded matters more when it is not the site's own.
_PRIVATE_IP_RE = re.compile(r"(?i)^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)")

# Atlas's own record of what Atlas did. Never a pivot target: an indicator
# appears in the trace *because the run wrote it there*, so "search the
# transcript for 203.0.113.44" is circular — and worse, observe_search would
# close the pivot the moment the trace mentioned both, marking work done
# that was never done.
from core.entities import is_format_namespace_url
from core.evidence_catalog import is_atlas_output


def pivots_path(case_dir: str | os.PathLike) -> Path:
    return Path(case_dir) / ".atlas" / "ioc_pivots.json"


def empty_ledger() -> dict[str, Any]:
    """``pivots``: the owed searches; ``layout[source][kind]``: how a source
    writes a path, a key or an account (observe_search); ``held[ioc]
    [source]``: an absence proved only for a layout not seen yet."""
    return {"schema_version": SCHEMA_VERSION, "pivots": {}, "layout": {}, "held": {}}


def load_pivots(case_dir: str | os.PathLike) -> dict[str, Any]:
    p = pivots_path(case_dir)
    if not p.is_file():
        return empty_ledger()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty_ledger()
    if not isinstance(data, dict):
        return empty_ledger()
    data.setdefault("pivots", {})
    data.setdefault("layout", {})
    data.setdefault("held", {})
    return data


def save_pivots(case_dir: str | os.PathLike, ledger: dict[str, Any]) -> Path:
    p = pivots_path(case_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(ledger, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    os.replace(tmp, p)
    return p


# ── classification ───────────────────────────────────────────────────────

def source_classes(rel_path: str) -> set[str]:
    """Forensic classes a source belongs to, from its path alone."""
    norm = str(rel_path or "").replace("\\", "/")
    parts = set(_NAME_PART_SPLIT.split(norm.lower()))
    found = {name for name, pat, words in _CLASS_PATTERNS
             if pat.search(norm) or parts & words}
    if not found:
        found.add("generic")
    return found


def _derived(rel_path: str) -> bool:
    top = str(rel_path or "").replace("\\", "/").lstrip("./").split("/", 1)[0].lower()
    return top in ("analysis", "exports")


def ioc_type(ioc: str) -> str:
    return str(ioc or "").split(":", 1)[0]


def ioc_value(ioc: str) -> str:
    return str(ioc or "").split(":", 1)[1] if ":" in str(ioc or "") else ""


def _search_terms(ioc: str) -> list[str]:
    """Concrete strings a search for this indicator would contain.

    An ``account:corp/jdoe`` is searched for as ``jdoe`` (and as the full
    pair); a path or a registry key is searched for by its last component as
    well as in full, because that is how an analyst actually greps, and the
    last component reads the same whichever separator a record writes (the
    ledger keeps forward slashes, a Windows record backslashes). The last
    component comes last; the pivot nudge prints it (``pattern_term``). A
    URL is searched for by its host as well as in full
    (core.ioc_catalog.url_host, the term the leave sweep reads a listing by),
    never by its last segment: a file or folder name alone stands in any
    table, and a table that holds it would be owed a search for the URL.
    """
    kind, value = ioc_type(ioc), ioc_value(ioc)
    if not value:
        return []
    terms = [value]
    if kind == "account" and "/" in value:
        terms.append(value.split("/", 1)[1])
    if kind in ("path", "reg"):
        comps = [c for c in re.split(r"[\\/]+", value) if c]
        base = comps[-1] if comps else ""
        if base and base != value:
            # A name too short to be a term is searched with its folder.
            if len(base) < 3 and len(comps) >= 2 and comps[-2] + "/" + base != value:
                terms.append(comps[-2] + "/" + base)
            terms.append(base)
    elif kind == "url":
        from core.ioc_catalog import url_host
        terms.append(url_host(value))
    return [t for t in terms if len(t) >= 3 and not _UNSEARCHABLE_RE.search(t)]


# A term no search could contain: a control character (a tab or a newline
# that reached the value unescaped), or the text escape of one before a
# capitalised word ("\tOperator"). A space or a lowercase "\temp" in a
# path is searchable.
_UNSEARCHABLE_RE = re.compile(r"[\x00-\x1f\x7f]|\\[tnr](?=[A-Z])")


def _is_pivotable(ioc: str) -> bool:
    kind, value = ioc_type(ioc), ioc_value(ioc)
    if kind in _NON_PIVOT_TYPES or not value:
        return False
    if not _search_terms(ioc):
        return False
    if kind not in _RELEVANCE:
        return False
    if kind == "ip" and (_LOOPBACK_IP_RE.match(value) or _NON_ROUTABLE_IP_RE.search(value)):
        return False
    # Single characters and ultra-common tokens make useless search terms.
    return len(value) >= 3


# ── inputs: indicators from beliefs, sources from the case ───────────────

def case_file_names(case_dir: str | os.PathLike) -> set[str]:
    """Basenames of the case's own files: evidence, exports, analysis."""
    names: set[str] = set()
    try:
        from core.evidence_catalog import iter_case_files
        for rel, _abs in iter_case_files(case_dir):
            names.add(rel.rsplit("/", 1)[-1].casefold())
    except Exception:  # noqa: BLE001
        pass
    return names


def _url_key(value: str) -> str:
    """A URL stripped of what cannot end one.

    The same link reaches the extractor with trailing escape and punctuation
    characters from the JSON it was read out of, so the published form and
    the extracted form are the same URL spelled differently.
    """
    return str(value or "").casefold().rstrip("\\\"',.;:)]}> \t")


def own_tool_urls(case_dir: str | os.PathLike | None) -> set[str]:
    """URLs Atlas emitted about itself, which are not evidence about the case.

    Atlas writes its own dashboard link into the case's trace, so the link
    recurs across calls and ranks as a high-signal indicator — the top one on
    a real run, ahead of anything the evidence actually contains. The gate
    then refuses to report until a finding names it, and no finding ever can:
    it says nothing about the case.

    Read from the record Atlas already keeps of that URL rather than matched
    by shape. A loopback address is not per se uninteresting — a web server
    configuration on a seized disk may genuinely reference one — so only the
    address Atlas itself published is dropped.
    """
    if not case_dir:
        return set()
    urls: set[str] = set()

    try:
        marker = Path(case_dir) / "analysis" / "dashboard.url"
        if marker.is_file():
            for line in marker.read_text(encoding="utf-8",
                                         errors="ignore").splitlines():
                line = line.strip()
                if line.lower().startswith(("http://", "https://")):
                    urls.add(_url_key(line))
    except Exception:  # noqa: BLE001
        pass
    return urls


def _ioc_key(value: str) -> str:
    """Comparable form of an indicator: lower-cased last path/domain segment,
    so ``EXAMPLE\\tempadmin`` meets the catalog's ``tempadmin`` and
    ``C:\\Users\\x\\evil.exe`` meets ``evil.exe``."""
    v = str(value or "").casefold().replace("\\", "/").rstrip("/")
    return v.rsplit("/", 1)[-1] or v


def _format_namespace(ent: str) -> bool:
    """A URL a namespace authority publishes as a document-format
    identifier: in every document of the format, so the evidence scan never
    demands a ruling on it. Only the scan asks; a belief that names one is
    the analyst's explicit statement and is read like any other."""
    return ioc_type(ent) == "url" and is_format_namespace_url(ioc_value(ent))


def indicators_from_beliefs(case_dir: str | os.PathLike) -> dict[str, str]:
    """Pivotable indicators mentioned by recorded beliefs.

    Returns ``{ioc: origin}`` where origin is the claim id it first appeared
    in — used only to explain *why* a pivot exists.

    Only what the IOC catalog attributes to attacker activity is a pivot.
    Beliefs come from findings alone: a disposition (a narration entry
    recording a search that found nothing) never reaches the claim graph,
    so writing down a clean miss cannot open the pivot it closed.
    Extracting every entity from every statement turned the case's own
    file names (``dc-01.vmdk``, ``dc-01_mft.csv``), the exporter's
    ``svchost.exe`` and a ``host:windows`` parsed out of a path into
    indicators, and the run then spent a batch every few turns searching
    all sources for them and recording "not found" findings.
    """
    from core.entities import domains_in, extract

    out: dict[str, str] = {}
    own = case_file_names(case_dir)

    def _is_case_file(ent: str) -> bool:
        kind, value = ioc_type(ent), ioc_value(ent)
        if kind not in ("file", "path"):
            return False
        base = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
        return base in own


    try:
        from core.ioc_catalog import build_catalog
        cat = build_catalog(case_dir)
        # A search obligation is internal work, not a deliverable: a value
        # the prose attributes to the attacker is searched for even before
        # the analyst types it. The owner's own assets are not: they are
        # affected assets, and searching every source for the file server's
        # own address is the flood this set exists to stop.
        # The sighted catalogue lists a value no call shows yet as context:
        # it is still searched for, so the seeds do not shrink.
        # A value the prose names with no side (the neutral frame: no
        # owner, so no verb makes it the attacker's) is attributed to
        # nobody and seeds no search either.
        attributed = {_ioc_key(str(i.get("value") or ""))
                      for i in list(cat.get("iocs") or []) + list(cat.get("review") or [])
                      + list(cat.get("context") or [])
                      if isinstance(i, dict) and i.get("side") != "victim"
                      and not (i.get("source") == "prose" and i.get("side") == "undetermined")}
    except Exception:  # noqa: BLE001
        attributed = set()
    # The catalog is the one definition of "attacker indicator". Falling back
    # to every entity in every belief while the catalog was still empty
    # opened pivots on a firewall's own management address and on encrypted
    # victim documents — nothing to pivot on is the right answer when
    # nothing is attributed yet.
    if not attributed:
        return out
    try:
        from core.claim_graph import load_graph
        graph = load_graph(case_dir)
        for node in (graph.get("nodes") or {}).values():
            if not isinstance(node, dict) or node.get("status") in ("superseded", "withdrawn"):
                continue
            statement = str(node.get("statement") or "")
            # Sites come from the opt-in reader: extract() has no domain type.
            ents = list(extract(statement)) + [f"domain:{d}" for d in sorted(domains_in(statement))]
            for ent in ents:
                if (_is_pivotable(ent) and ent not in out and not _is_case_file(ent)
                        and _ioc_key(ioc_value(ent)) in attributed):
                    out[ent] = str(node.get("id") or "claim")
    except Exception:  # noqa: BLE001
        pass
    return out


# Ranking weight for an indicator the run has seen but not recorded. External
# network/identity indicators outrank internal IPs, which recur as ordinary
# infrastructure noise.
_INDICATOR_WEIGHT = {"url": 5, "domain": 5, "email": 5, "account": 4, "user": 4,
                     "md5": 3, "sha1": 3, "sha256": 3, "file": 2, "ip": 1}


def _indicator_weight(kind: str, value: str) -> int:
    if kind == "ip" and not _PRIVATE_IP_RE.match(value):
        return 3  # an outside address the analyst never named: a C2 shape
    return _INDICATOR_WEIGHT.get(kind, 0)


# The executor keeps each call's whole stdout on disk while the model sees a
# capped excerpt; a beacon that starts late in a large capture summary is in
# the file and in no excerpt. The full entity extractor is minutes on a file
# that size, so the file is swept with three narrow patterns for the kinds
# that survive truncation (addresses, URLs, mail addresses) and only the
# unique matches go through the extractor. Scanned once per file.
_SPILL_SCAN_CAP = 32 * 1024 * 1024
from core.entities import IPV4_TOKEN, SEGMENT_CONTEXT, is_path_segment  # noqa: E402

_SPILL_TOKEN_RES = (
    # The address shape of core.entities, as bytes; a local path's segment
    # among its matches is left out by _address_tokens.
    re.compile(IPV4_TOKEN.encode()),
    # A backslash is no URL character: in a JSON spill an escaped quote
    # follows the link, and a token that keeps the backslash names a URL no
    # finding can ever match.
    re.compile(rb"https?://[^\s'\"<>\\]{4,200}", re.I),
    re.compile(rb"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"),
)
# The kinds those three patterns find (ioc_type): the only ones a spill over
# SPILL_READ_CHARS is read whole for.
_SWEPT_KINDS = frozenset({"ip", "url", "email"})
_spill_cache: dict[tuple, frozenset] = {}


_SPILL_HEAD_BYTES = 64 * 1024
# The bytes before an address the segment test reads: SEGMENT_CONTEXT
# characters, doubled because escaping multiplies a head's separators (JSON
# writes each backslash twice). The network heads are ASCII, one byte a
# character; a window cut inside a multi-byte UTF-8 character decodes to a
# replacement at its far end, never at the separator.
_SEGMENT_BYTES = 2 * SEGMENT_CONTEXT


def _address_tokens(data: bytes) -> set[bytes]:
    """The address tokens of a spill less a local path's segments (a version
    folder; core.entities.is_path_segment, which reads an escaped separator
    run as written, so a JSON spill, a JSON row and a JSON string inside a
    row take the plain text's test). A token kept once is not tested again."""
    kept: set[bytes] = set()
    for m in _SPILL_TOKEN_RES[0].finditer(data):
        tok = m.group(0)
        if tok in kept:
            continue
        start, end = m.span()
        before = data[max(0, start - _SEGMENT_BYTES):start].decode("utf-8", "replace")
        if not is_path_segment(before, data[end:end + 8].decode("latin-1")):
            kept.add(tok)
    return kept


def _spilled_entities(path: str, entry: dict | None = None, rows: str | None = None,
                      drop: frozenset | None = None) -> frozenset:
    """Discriminative network and identity entities in a retained full tool
    output. With the call's ``entry``, the head of a JSON spill (before its
    first nested container) loses the request fields and the alternatives
    object first, through the one echo-free reader's rule, so an echoed
    pattern recurring in three search spills is not read as evidence. With
    ``rows`` (the spill's rows, core.indicators.rows_text) those are swept
    instead of the file's bytes, by the same three patterns. ``drop``: the
    tool's own lines (own_text_lines), left out before the sweep."""
    try:
        st = os.stat(path)
    except OSError:
        return frozenset()
    key = (path, st.st_size, st.st_mtime_ns, (entry or {}).get("call_id"), rows is not None,
           hash(drop) if drop else 0)
    hit = _spill_cache.get(key)
    if hit is not None:
        return hit
    from core.entities import discriminative, extract
    if rows is not None:
        data = _without_lines(rows, drop).encode("utf-8", "replace")
    else:
        try:
            with open(path, "rb") as f:
                data = f.read(_SPILL_SCAN_CAP)
        except OSError:
            return frozenset()
        if drop:
            data = _without_lines(data.decode("utf-8", "replace"), drop).encode("utf-8", "replace")
    if rows is None and entry and data.lstrip()[:1] == b"{":
        from core.indicators import _argument_keys, _without_echo_fields, request_strings
        head = data[:_SPILL_HEAD_BYTES].decode("utf-8", "replace")
        # The head begins the output: a native result's own words at its
        # top level go too (core.indicators._rows_of's guidance rule).
        stripped = _without_echo_fields(head, request_strings(entry), _argument_keys(entry),
                                        guidance=str(entry.get("cmd") or "").startswith("<py>:"))
        data = stripped.encode("utf-8", "replace") + data[_SPILL_HEAD_BYTES:]
    tokens = _address_tokens(data)
    for rx in _SPILL_TOKEN_RES[1:]:
        if len(tokens) > 20000:
            break
        tokens.update(rx.findall(data))
    text = " ".join(t.decode("utf-8", "replace") for t in tokens)
    ents = frozenset(discriminative(extract(text)))
    if len(_spill_cache) > 512:
        _spill_cache.clear()
    _spill_cache[key] = ents
    return ents


def _without_lines(text: str, drop: frozenset | None) -> str:
    """``text`` less the lines whose stripped form is in ``drop``."""
    if not drop:
        return text
    return "\n".join(ln for ln in text.splitlines() if ln.strip() not in drop)


# The first and last lines of a retained output, by file version: what
# own_text_lines compares across a tool's outputs. A small dict
# cleared when full, like _EXTRACTED_MEMO.
_LINES_CACHE: dict[tuple, tuple[list[str], list[str]]] = {}
_EDGE_LINES = 64


def _output_lines(entry: dict) -> tuple[list[str], list[str]]:
    """(head, tail) of a call's output as stripped lines, at most _EDGE_LINES
    each: the retained file when the scan takes it whole (SPILL_READ_CHARS),
    else the excerpt. A short output's head and tail overlap."""
    from core.indicators import SPILL_READ_CHARS
    spill = str(entry.get("stdout_file") or "")
    if spill:
        try:
            st = os.stat(spill)
            key = (spill, st.st_size, st.st_mtime_ns)
            hit = _LINES_CACHE.get(key)
            if hit is not None:
                return hit
            if st.st_size <= SPILL_READ_CHARS:
                with open(spill, "rb") as f:
                    lines = [ln.strip() for ln in f.read(SPILL_READ_CHARS).decode("utf-8", "replace").splitlines()]
                out = (lines[:_EDGE_LINES], lines[-_EDGE_LINES:])
                if len(_LINES_CACHE) > 512:
                    _LINES_CACHE.clear()
                _LINES_CACHE[key] = out
                return out
        except OSError:
            pass
    lines = [ln.strip() for ln in str(entry.get("stdout_excerpt") or "").splitlines()]
    return lines[:_EDGE_LINES], lines[-_EDGE_LINES:]


def own_text_lines(entries, *, min_outputs: int = 3) -> dict:
    """{call id: the lines that are the tool's own text}. A tool that
    printed at least ``min_outputs`` successful outputs over at least two
    distinct requests has own text in its head block (the lines from the
    start of every output that agree, up to the first that differs) and
    its tail block (the same from the end): a banner, a trailer with the
    tool's name and links. A record line never sits there in every output
    of different inputs; a block that covers a whole output tells banner
    from data by nothing and is not taken. The request echo is not this
    rule's business (core.indicators.rows_text takes it out). A
    value only one tool ever prints, at a fixed place in each of its
    outputs, is taken as that tool's text; _extracted_by_calls restores a value
    another tool's rows corroborate."""
    from core.coverage_ledger import _entry_tool
    from core.execution_log import is_result_record
    from core.forensic_citation import own_words_entry
    from core.indicators import request_strings
    by_tool: dict[str, list[dict]] = {}
    for e in entries or []:
        if not isinstance(e, dict) or e.get("type") != "tool_call" or e.get("success") is False \
                or own_words_entry(e) or is_result_record(e):
            continue             # a result record is no output of the program
        cmd = str(e.get("cmd") or "")
        name = _entry_tool(e) or str(e.get("mcp_tool") or "") or (cmd.split() or ["?"])[0]
        by_tool.setdefault(name, []).append(e)
    out: dict = {}
    for calls in by_tool.values():
        if len(calls) < min_outputs or len({request_strings(e) for e in calls}) < 2:
            continue
        edges = [_output_lines(e) for e in calls]
        if any(not head for head, _tail in edges):
            continue
        shortest = min(min(len(head), len(tail)) for head, tail in edges)
        head_block: list[str] = []
        for i in range(shortest):
            line = edges[0][0][i]
            if line and all(h[i] == line for h, _t in edges[1:]):
                head_block.append(line)
            else:
                break
        tail_block: list[str] = []
        for i in range(1, shortest + 1):
            line = edges[0][1][-i]
            if line and all(t[-i] == line for _h, t in edges[1:]):
                tail_block.append(line)
            else:
                break
        if len(head_block) + len(tail_block) >= shortest:
            # The blocks meet: at least one output would be own text
            # throughout, which tells banner from data by nothing.
            continue
        own = set(head_block) | set(tail_block)
        if own:
            for e in calls:
                out[e.get("call_id")] = frozenset(own)
    return out


# Commands whose output is a listing of what is on a disk. What they print
# are names, never traffic: a folder called 1.0.0.1 is a module version,
# and it recurs in every listing of every image. Only files and paths are
# read from them.
LISTING_TOOLS = frozenset({
    "fls", "ls", "find", "tree", "dir", "mmls", "fsstat", "istat", "ils",
    "ffind", "ifind",
})


# An archiver whose list verb prints member names as a listing does.
_ARCHIVERS = frozenset({"7z", "7za"})


def _lists_names(cmd: str) -> bool:
    words = (cmd or "").split(None, 2)
    program = os.path.basename(words[0]) if words else ""
    return program in LISTING_TOOLS or (program in _ARCHIVERS and words[1:2] == ["l"])


# The scan's per-call extraction (_extracted_by_calls), the newest trace
# version per case: the blocker, the knowledge index and the report's
# Limitations read the same version several times. {case: (digest of its
# tool calls: id, outcome, spill, excerpt length and head; (seen, partial))},
# a hit only on an equal digest, cleared when more than 32 cases are held.
# It holds what the calls showed and nothing read from the case's files.
_EXTRACTED_MEMO: dict[str, tuple[str, tuple[dict[str, set], dict[str, frozenset]]]] = {}


def _call_entities(e: dict, drop=None) -> set[str]:
    """The entities one successful tool call's printed rows hold: the rows
    only, never its command line nor the lines ``drop`` names (its tool's
    own banner and trailer, own_text_lines); a listing's files and paths
    only; a URL cut short beside its whole in the same output left out.
    The one reading of what a call showed: the scan counts by it
    (_extracted_by_calls) and a disposition's cited calls are read by it
    (_grounded)."""
    from core.entities import discriminative, extract, scan_text

    # The rows the call printed, never its header: a result set's
    # counts and notes are Atlas's own words about the result
    # (core.indicators.rows_text), however often they recur.
    from core.indicators import SPILL_READ_CHARS, rows_text, scan_rows_text
    printed, edited = scan_rows_text(e, str(e.get("stdout_excerpt") or ""), drop=drop)
    shown = _without_lines(printed, drop)
    ents = discriminative(extract(scan_text(shown)))
    if edited is not None:
        # A DOMAIN\user-shaped pair the call printed only inside a
        # path-role cell is read as part of that path (scan_rows_text): its
        # account goes, every other entity stays. Limit: a command line in
        # such a cell (a service's ImagePath) loses an account its arguments
        # name.
        held = extract(scan_text(edited))
        ents = {x for x in ents if ioc_type(x) != "account" or x in held}
    spill = str(e.get("stdout_file") or "")
    if spill:
        try:
            whole = os.path.getsize(spill) <= SPILL_READ_CHARS
        except OSError:
            whole = False
        # A spill the reader takes whole is swept over its rows; a
        # larger one by bytes, its head stripped of the request.
        ents |= _spilled_entities(spill, e, rows_text(e) if whole else None, drop=drop)
    if _lists_names(str(e.get("cmd") or "")):
        ents = {x for x in ents if ioc_type(x) in ("file", "path")}
    return _without_cut_urls(ents)


def _seen_by_calls(entries, case_dir=None) -> dict[str, set]:
    """{entity: the distinct tool call ids whose printed rows hold it}: the
    rows only, never the command line nor a tool's own banner or trailer
    lines (own_text_lines); no case file, own tool URL, own container digest
    or document-format namespace; a URL cut short beside its whole in the
    same call left out. The calls are read once per trace version
    (_extracted_by_calls), the case's own values left out on every call.
    The map is fresh, its sets are shared: read-only."""
    return _scan_calls(entries, case_dir)[0]


def _scan_calls(entries, case_dir=None) -> tuple[dict[str, set], dict[str, frozenset]]:
    """(seen, partial): ``seen`` as _seen_by_calls returns it; ``partial``
    {call id: the kinds whose whole output the scan read}, only for calls
    not read whole for every kind. A spill over SPILL_READ_CHARS, swept by
    bytes, is read whole for _SWEPT_KINDS only; a spill too large to sweep,
    a spill file that is gone, or an excerpt cut at the trace's bound with
    no spill is read whole for no kind. Limit: a sweep that stops at its
    token bound reads its later patterns' kinds from the excerpt, and such
    a call still counts as read whole for them.
    The map is fresh, its sets and ``partial`` are shared: read-only."""
    rows = [e for e in entries or [] if isinstance(e, dict)]
    extracted, partial = _extracted_by_calls(rows, case_dir)
    # What the case itself holds is read on every call, never memoized: its
    # files, its own tool URL and its container digests change without a
    # tool call (Atlas's writers under analysis/, a reset, the ledger).
    # Ceiling: one walk of the case's files plus the catalog, ledger and
    # mount plan loads per reader call, and the catalog is not small on a
    # large case; a stat-keyed memo of those files only if a profile shows
    # the cost.
    own = case_file_names(case_dir) if case_dir else set()
    own_urls = own_tool_urls(case_dir)
    own_digests = _container_digests(case_dir) if case_dir else set()

    def _is_case_file(ent: str) -> bool:
        kind, value = ioc_type(ent), ioc_value(ent)
        if kind not in ("file", "path"):
            return False
        base = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].casefold()
        return base in own

    seen = {ent: cids for ent, cids in extracted.items()
            if not _is_case_file(ent) and _url_key(ioc_value(ent)) not in own_urls
            and ioc_value(ent).casefold() not in own_digests}
    return seen, partial


def _extracted_by_calls(rows: list[dict], case_dir=None) -> tuple[dict[str, set], dict[str, frozenset]]:
    """(seen, partial) of _scan_calls before the case's own files, tool URLs
    and container digests are left out: a function of the trace alone,
    memoized per case by a digest of its tool calls (_EXTRACTED_MEMO).
    ``case_dir`` is only the memo's key: call ids restart in every case and
    the digest reads an excerpt's head only. Each filter left to _scan_calls
    is a per-entity predicate, so filtering after the restore below keeps
    the result unchanged. Private to _scan_calls; shared and read-only."""
    from collections import defaultdict

    from core.entities import discriminative, extract, scan_text
    from core.forensic_citation import own_words_entry

    import hashlib
    sig = hashlib.sha1("\x1f".join(
        f"{e.get('call_id')}|{e.get('success')}|{e.get('stdout_file') or ''}|"
        f"{len(str(e.get('stdout_excerpt') or ''))}|{str(e.get('stdout_excerpt') or '')[:64]}"
        for e in rows if e.get("type") == "tool_call").encode("utf-8", "replace")).hexdigest()
    case_key = str(case_dir or "")
    hit = _EXTRACTED_MEMO.get(case_key)
    if hit is not None and hit[0] == sig:
        return hit[1]
    from core.execution_log import TRACE_EXCERPT_CHARS
    from core.indicators import SPILL_READ_CHARS
    partial: dict[str, frozenset] = {}
    # A tool's own banner and trailer lines are no evidence, however many
    # outputs repeat them (own_text_lines).
    own_lines = own_text_lines(rows)
    from core.coverage_ledger import _entry_tool
    seen: dict[str, set] = defaultdict(set)
    tools_of: dict[str, set] = {}
    from_own: dict[str, set] = {}
    from core.execution_log import is_result_record
    for e in rows:
        if e.get("type") != "tool_call" or e.get("success") is False or own_words_entry(e) \
                or is_result_record(e):
            continue             # a call's second entry: a value counts once per call
        drop = own_lines.get(e.get("call_id"))
        spill = str(e.get("stdout_file") or "")
        try:
            size = os.path.getsize(spill) if spill else -1
        except OSError:
            size = None
        if size is None or size > _SPILL_SCAN_CAP or (
                size < 0 and len(str(e.get("stdout_excerpt") or "")) >= TRACE_EXCERPT_CHARS):
            partial[e.get("call_id")] = frozenset()
        elif size > SPILL_READ_CHARS:
            partial[e.get("call_id")] = _SWEPT_KINDS
        for ent in _call_entities(e, drop):
            if _is_pivotable(ent) and not _format_namespace(ent):
                seen[ent].add(e.get("call_id"))
                tools_of.setdefault(ent, set()).add(_entry_tool(e) or str(e.get("mcp_tool") or ""))
        if drop:
            # What the dropped lines held, kept apart: a value another tool's
            # rows corroborate is evidence after all (restored below).
            own_ents = discriminative(extract(scan_text("\n".join(sorted(drop)))))
            for ent in _without_cut_urls(own_ents):
                if _is_pivotable(ent):
                    from_own.setdefault(ent, set()).add((e.get("call_id"), _entry_tool(e) or str(e.get("mcp_tool") or "")))
    for ent, calls in from_own.items():
        tools = {t for _c, t in calls}
        if seen.get(ent) and (tools_of.get(ent, set()) - tools):
            seen[ent].update(c for c, _t in calls)
    if len(_EXTRACTED_MEMO) > 32:
        _EXTRACTED_MEMO.clear()
    _EXTRACTED_MEMO[case_key] = (sig, (dict(seen), partial))
    return _EXTRACTED_MEMO[case_key][1]


def _rulings(entries, case_dir=None) -> tuple[set[str], str]:
    """The entities the run's asserted findings name, in their text or their
    claim's typed rows, and that text casefolded (a withdrawn finding is no
    ruling). A disposition rules on a
    value only where its cited calls ground it (_disposition_rulings,
    _grounded); plain narration never does, or announcing a search would
    silence the demand for its result."""
    from core.claim_graph import asserted_finding_entries
    from core.entities import extract
    rows = [e for e in entries or [] if isinstance(e, dict)]
    recorded: set[str] = set()
    named: list[str] = []
    for e in asserted_finding_entries([e for e in rows if e.get("type") == "finding"], case_dir):
        desc = str(e.get("description") or e.get("content") or "")
        recorded.update(extract(desc))
        named.append(desc)
    # A current belief's typed indicator rows (record_finding's indicators)
    # live on its claim node, never in the trace entry: a value a finding
    # cites only as a row is recorded too, as the IOC catalog lists it.
    if case_dir:
        try:
            from core.evidence_leave import _typed_rows
            for r in _typed_rows(case_dir):
                recorded.update(extract(str(r["value"])))
                named.append(str(r["value"]))
        except Exception:  # noqa: BLE001 - an unreadable graph adds no rows
            pass
    return recorded, "\n".join(named).casefold()


def _cited_evidence(ids, by: dict) -> list[dict]:
    """The tool calls ``ids`` cite that can show a value in the case: a
    result record read by its executor entries (core.middleware), a failed
    call, the run's own words and a provider lookup left out
    (forensic_citation.citation_class)."""
    from core.execution_log import is_result_record
    from core.forensic_citation import citation_class
    out: list[dict] = []
    for c in ids if isinstance(ids, (list, tuple)) else []:
        e = by.get(c)
        if not isinstance(e, dict):
            continue
        if is_result_record(e):
            out += [x for x in (by.get(i) for i in e.get("input_call_ids") or [])
                    if isinstance(x, dict) and not is_result_record(x)
                    and x.get("success") is not False and citation_class(x) == "evidence"]
        elif e.get("success") is not False and citation_class(e) == "evidence":
            out.append(e)
    return out


def _disposition_rulings(entries) -> list[dict]:
    """The live dispositions (execution_log.live_dispositions), each as
    {entry, text, named, low, listed, listed_low, cited}: what its text
    names as the extractor reads it and the text casefolded, the same of
    the values its ``rules_out`` lists (the ones it rules out as no
    indicator, tools.misc.record_agent_message), and the evidence calls its
    ids cite, resolved in ``entries`` itself (_cited_evidence)."""
    from core.entities import extract
    from core.execution_log import live_dispositions
    rows = [e for e in entries or [] if isinstance(e, dict)]
    by = {e.get("call_id"): e for e in rows if e.get("type") == "tool_call"}
    out = []
    for d in live_dispositions(rows):
        text = str(d.get("description") or d.get("content") or "")
        listed = "\n".join(str(r.get("value") or "") for r in d.get("rules_out") or [] if isinstance(r, dict))
        out.append({"entry": d, "text": text, "named": extract(text), "low": text.casefold(),
                    "listed": extract(listed) if listed else set(), "listed_low": listed.casefold(),
                    "cited": _cited_evidence(d.get("input_call_ids"), by)})
    return out


def _call_searched(ent: str, e: dict) -> bool:
    """Whether the call searched ``ent`` and settled it: its command or
    arguments name the value (_indicator_searched, read as observe_search
    reads a call) and the result shows it or proves it absent by
    observe_search's own rule (_Call, _verdict, no source layout known), so
    a search that stopped early settles only what its result shows or
    lists as having no row."""
    cmd = str(e.get("cmd") or "")
    blob = f"{cmd[5:]} {e.get('args') or ''}" if cmd.startswith("<py>:") else cmd
    if not _indicator_searched(ent, _as_written(blob.lower().replace("\\\\", "\\"))):
        return False
    try:
        return _verdict(ent, "", _Call(blob, str(e.get("stdout_excerpt") or ""), None), {})[0] == "settle"
    except Exception:  # noqa: BLE001 - a result that does not read settles nothing
        return False


def _grounded(ent: str, ruling: dict, own: dict, shows: dict) -> bool:
    """Whether one of the disposition's cited calls showed ``ent`` (a row
    holds it, _call_entities with the tool's own lines ``own`` left out) or
    searched it (_call_searched). ``shows`` keeps each cited call's reading
    for the other values and dispositions of one pass. Known limit: a value
    a cited call printed only in its tool's banner lines grounds nothing,
    though the scan restores it when another tool's rows corroborate it."""
    for e in ruling["cited"]:
        cid = e.get("call_id")
        if cid not in shows:
            shows[cid] = _call_entities(e, own.get(cid))
        if ent in shows[cid] or _call_searched(ent, e):
            return True
    return False


def _ruled_by(ent: str, rulings: list[dict], own: dict, shows: dict, *,
              listed: bool = True) -> tuple[dict | None, dict | None]:
    """(the first live disposition naming ``ent`` that its cited calls
    ground, the latest naming it at all): a disposition rules on what it
    names only where a call it cites showed or searched it; the latest
    naming one is the attempt a note about the ruling answers. With
    ``listed`` (a ruling that the value is no indicator) a disposition names
    only what its rules_out lists, so a summary that mentions the intrusion's
    own address rules nothing out; without it (a leave, the address line)
    its text names what it is about, its list included."""
    named = [r for r in rulings if (_named(ent, r["listed"], r["listed_low"]) if listed else
                                    _named(ent, r["named"] | r["listed"], r["low"] + "\n" + r["listed_low"]))]
    return next((r for r in named if _grounded(ent, r, own, shows)), None), (named[-1] if named else None)


def _first_grounding(ent: str, cids, by: dict, own: dict, shows: dict):
    """The first call of ``cids`` (trace order) that grounds ``ent`` when a
    disposition cites it alone (_grounded over _cited_evidence), or None: a
    call the scan counts but no citation can rest on (a provider lookup, a
    value only in its tool's banner lines) is never offered."""
    for c in sorted(cids, key=_call_order):
        if _grounded(ent, {"cited": _cited_evidence([c], by)}, own, shows):
            return c
    return None


def ruling_gap(d: dict) -> str:
    """What the demand row ``d`` says of a disposition that lists the value
    but grounds it in no cited call, or names it without listing it
    (unrecorded_evidence_indicators' named_by, unlisted, shown_by), for the
    texts that ask for the ruling; "" without one."""
    if not d.get("named_by"):
        return ""
    return (f"disposition call {d['named_by']} "
            + ("names it but its rules_out does not list it" if d.get("unlisted")
               else "cites no call that showed or searched it")
            + (f"; call {d['shown_by']} shows it" if d.get("shown_by") else ""))


def _named(ent: str, recorded: set[str], text: str) -> bool:
    """Whether a ruling names ``ent``: as the extractor reads it, or quoted
    as printed (an account is shown as domain/user, not as the DOMAIN\\user
    it was read from), so a demand is never met only by guessing the
    spelling."""
    if ent in recorded:
        return True
    # A URL written without its query, fragment or trailing slash names
    # the same resource; a deeper path does not.
    if ioc_type(ent) == "url":
        bare = re.split(r"[?#]", ioc_value(ent).casefold(), maxsplit=1)[0].rstrip("/")
        if bare and re.search(rf"(?<![\w.]){re.escape(bare)}(?![\w/-])(?!\.\w)", text):
            return True
    # A trailing dot ends a sentence as often as it continues a name, so
    # only a dot that carries on into another word disqualifies a match.
    return bool(text) and re.search(
        rf"(?<![\w.]){re.escape(ioc_value(ent).casefold())}(?!\w)(?!\.\w)", text) is not None


def unrecorded_evidence_indicators(entries, case_dir=None, *,
                                   min_calls: int = 3,
                                   limit: int | None = None,
                                   dispositions: bool = True) -> list[dict]:
    """Discriminative indicators that recur across the run's tool output but
    appear in no recorded finding or disposition.

    The pivot ledger above seeds from beliefs, so an indicator the analyst
    never wrote down never enters it. This is the reverse view — what the
    evidence keeps showing that the analyst has not recorded — the gap behind
    a run that reads a C2 domain or a compromised account dozens of times and
    reports without a finding about it.

    ``entries`` is the execution-log trace (tool_call and finding entries).
    Returns ``[{value, kind, calls}]`` ranked by indicator type then how many
    distinct successful tool calls surfaced it, each seen in at least
    ``min_calls`` distinct calls. This is the whole population; what a gate
    may ask for out of it is ``unrecorded_demand``'s decision. Each row
    carries ``kind_population`` (its kind's recurring members, recorded
    included) and ``singled_out``: in a kind above UNRECORDED_DEMAND_CAP,
    whether the member is seen in at least ``min_calls`` calls that each
    show at most UNRECORDED_DEMAND_CAP of its kind and were read whole for
    it, and its kind's whole singled-out set (recorded included) fits the
    room the sparse kinds' populations leave of the cap, the heavier kind
    first. The mark reads the evidence only, never a ruling.

    The rows are read, never the call's command line (the run's own words,
    as a result set's header is). The case's own container digests (an
    image's acquisition hash) are no indicator. A URL a longer URL of the
    same call's output continues inside its host is that URL cut short (a
    strings pass breaks a UTF-16 run). With ``dispositions`` False only
    findings count as rulings. A live disposition rules on a value its
    rules_out lists only where a call it cites showed or searched it
    (_ruled_by); a value it lists without that, or names in its text without
    listing it (``unlisted``), stays, its row carrying ``named_by`` (the
    latest such disposition's call id) and ``shown_by`` (the first call that
    would ground the value if cited, _first_grounding; absent when none
    would), which the texts asking for the ruling print (ruling_gap).
    """
    seen, partial = _scan_calls(entries, case_dir)
    recorded, text = _rulings(entries, case_dir)
    rulings = _disposition_rulings(entries) if dispositions else []
    own = own_text_lines(entries) if rulings else {}
    shows: dict = {}
    by = ({e.get("call_id"): e for e in entries or [] if isinstance(e, dict) and e.get("type") == "tool_call"}
          if rulings else {})
    # How crowded a kind is has to be read off the evidence, not off what is
    # left to ask about: counting only the unrecorded would let a kind too
    # crowded to ask about become askable as the analyst rules on it, so
    # obeying the invitation to record the one that matters would turn the
    # rest into a demand.
    # A kind's population counts its demandable members and its members
    # below DEMAND_WEIGHT apart: fifteen private addresses must not make the
    # address kind dense and hide the one outside address it holds.
    population: dict[tuple[str, bool], int] = {}

    def _slot(ent: str) -> tuple[str, bool]:
        return ioc_type(ent), _indicator_weight(ioc_type(ent), ioc_value(ent)) >= DEMAND_WEIGHT
    slot_of = {ent: _slot(ent) for ent in seen}
    weight: dict[tuple[str, bool], int] = {}
    for ent, cids in seen.items():
        if len(cids) >= min_calls:
            population[slot_of[ent]] = population.get(slot_of[ent], 0) + 1
            weight[slot_of[ent]] = _indicator_weight(ioc_type(ent), ioc_value(ent))
    # Inside a dense kind the call count measures listing overlap; how many
    # of its kind each call showed separates a value read apart from the
    # listings that repeat the rest (UNRECORDED_DEMAND_CAP's comment).
    shown: dict[tuple, int] = {}
    for ent, cids in seen.items():
        for c in cids:
            shown[c, slot_of[ent]] = shown.get((c, slot_of[ent]), 0) + 1
    singled: dict[tuple[str, bool], set] = {}
    for ent, cids in seen.items():
        sl = slot_of[ent]
        if len(cids) >= min_calls and population[sl] > UNRECORDED_DEMAND_CAP and sum(
                1 for c in cids if shown[c, sl] <= UNRECORDED_DEMAND_CAP
                and (c not in partial or sl[0] in partial[c])) >= min_calls:
            singled.setdefault(sl, set()).add(ent)
    room = UNRECORDED_DEMAND_CAP - sum(n for sl, n in population.items()
                                       if sl[1] and n <= UNRECORDED_DEMAND_CAP)
    admitted: set[str] = set()
    for sl in sorted((sl for sl in singled if sl[1]), key=lambda sl: (-weight[sl], sl[0])):
        if len(singled[sl]) <= room:
            admitted |= singled[sl]
            room -= len(singled[sl])

    out = []
    for ent, cids in seen.items():
        if len(cids) < min_calls or _named(ent, recorded, text):
            continue
        ruled, naming = _ruled_by(ent, rulings, own, shows) if rulings else (None, None)
        if ruled is not None:
            continue
        row = {"value": ioc_value(ent), "kind": ioc_type(ent), "calls": len(cids),
               "kind_population": population.get(_slot(ent), 0), "singled_out": ent in admitted}
        if naming is None and rulings:
            naming = next((r for r in reversed(rulings) if _named(ent, r["named"], r["low"])), None)
            if naming is not None:
                row["unlisted"] = True
        if naming is not None:
            row["named_by"] = naming["entry"].get("call_id")
            shown_by = _first_grounding(ent, cids, by, own, shows)
            if shown_by is not None:
                row["shown_by"] = shown_by
        out.append(row)
    out.sort(key=lambda d: (_indicator_weight(d["kind"], d["value"]), d["calls"]),
             reverse=True)
    return out[:limit]


def _call_order(cid) -> tuple:
    """A call id's place in the trace: numbers in order, anything else after."""
    return (0, int(cid)) if str(cid).isdigit() else (1, 0)


def _container_digests(case_dir) -> set[str]:
    """The digests of the case's own containers: an image's acquisition hashes
    and full preflight digest (the mount plan), and the catalog's full
    fingerprint of a disk or memory image (a container unit of the coverage
    ledger, or a path read as a disk image). A plain evidence file's digest
    is not among them: a sample supplied as evidence keeps its hash
    demanded."""
    out: set[str] = set()
    try:
        from core.mount_plan import load_mount_plan
        for img in load_mount_plan(case_dir).get("images") or []:
            pre = img.get("hash_preflight") if isinstance(img, dict) else None
            if isinstance(pre, dict):
                out |= {str(v).casefold() for v in (pre.get("acquisition_hashes") or {}).values() if v}
                if pre.get("full_hash") and pre.get("md5"):
                    out.add(str(pre["md5"]).casefold())
    except Exception:  # noqa: BLE001 - no plan, no image digests
        pass
    try:
        # A container is what the coverage ledger took in as one (a disk or a
        # memory image), else a path the classifier reads as a disk image.
        from core.coverage_ledger import CONTAINER_KIND, load_ledger
        from core.evidence_catalog import load_catalog
        held = {str(u.get("path") or "").replace("\\", "/") for u in (load_ledger(case_dir).get("units") or {}).values()
                if isinstance(u, dict) and u.get("kind") == CONTAINER_KIND}
        for unit in (load_catalog(case_dir).get("units") or {}).values():
            path = str(unit.get("path") or "").replace("\\", "/") if isinstance(unit, dict) else ""
            if (path and unit.get("fingerprint_mode") == "full" and unit.get("content_sha256")
                    and (path in held or "disk" in source_classes(path))):
                out.add(str(unit["content_sha256"]).casefold())
    except Exception:  # noqa: BLE001
        pass
    return out


def _without_cut_urls(ents: set[str]) -> set[str]:
    """``ents`` without a URL that ends at its host and that a longer URL of
    the same set continues inside the host ("https://www.ex" beside
    "https://www.example.com/a"): one call's output, so a fragment and its
    whole are the same printed link. Known limit: a bare-host URL a longer
    host of the same output continues ("https://a.example" beside
    "https://a.example.org/x") is dropped there too; the longer one stays."""
    import bisect
    urls = sorted(ioc_value(x).casefold() for x in ents if ioc_type(x) == "url")

    def cut(u: str) -> bool:
        if "/" in u.split("://", 1)[-1]:
            return False
        i = bisect.bisect_right(urls, u)
        return i < len(urls) and urls[i].startswith(u) and re.match(r"[a-z0-9.-]", urls[i][len(u)]) is not None
    return {x for x in ents if not (ioc_type(x) == "url" and cut(ioc_value(x).casefold()))}


def ruled_out_without_finding(entries, case_dir=None, *, min_calls: int = 3) -> list[dict]:
    """The recurring values of a demandable kind (DEMAND_WEIGHT) that a
    disposition ruled out and no asserted finding names, each with the first
    disposition call naming it and that disposition's clause about it (its
    stated reason, as written and whole: the line that prints it groups the
    values one clause rules out and cuts the clause). One scan of the trace
    (_seen_by_calls). A disposition is kept out of the findings and the
    report, so the report's Limitations list these
    (investigation_exit.open_limit_lines). Only live dispositions count
    (a withdrawn one rules on nothing), and only the values their rules_out
    lists. The row is the first disposition
    whose cited calls ground the value (_ruled_by), else the latest listing
    it, with ``grounded`` saying which, and ``rests_on``: the claim ids of
    the asserted findings whose cited rows hold the value beside a value
    they name (_rests_on), the conflict a reader of the line weighs."""
    from core.claim_graph import asserted_finding_entries
    from core.entities import extract
    rows = [e for e in entries or [] if isinstance(e, dict)]
    seen = _seen_by_calls(rows, case_dir)
    recorded, text = _rulings(rows, case_dir)
    rulings = _disposition_rulings(rows)
    if not rulings:
        return []
    own, shows = own_text_lines(rows), {}
    by = {e.get("call_id"): e for e in rows if e.get("type") == "tool_call"}
    findings = [(str(f.get("claim_id") or f"finding call {f.get('call_id')}"),
                 _cited_evidence(list(f.get("input_call_ids") or []) + [f.get("linked_call_id")], by),
                 [ioc_value(v).casefold() for v in extract(str(f.get("description") or "")) if _is_pivotable(v)])
                for f in asserted_finding_entries([e for e in rows if e.get("type") == "finding"], case_dir)]
    out = []
    for ent, cids in seen.items():
        if (len(cids) < min_calls or _indicator_weight(ioc_type(ent), ioc_value(ent)) < DEMAND_WEIGHT
                or _named(ent, recorded, text)):
            continue
        ruled, naming = _ruled_by(ent, rulings, own, shows)
        r = ruled or naming
        if r is None:
            continue
        out.append({"value": ioc_value(ent), "kind": ioc_type(ent), "calls": len(cids),
                    "disposition": r["entry"].get("call_id"), "reason": _clause_of(r["text"], ioc_value(ent)),
                    "grounded": ruled is not None, "rests_on": _rests_on(ent, findings, own, shows)})
    out.sort(key=lambda d: (_indicator_weight(d["kind"], d["value"]), d["calls"]), reverse=True)
    return out


def _rests_on(ent: str, findings: list[tuple[str, list[dict], list[str]]], own: dict, shows: dict) -> list[str]:
    """The ids of the findings ``findings`` ((id, cited evidence calls,
    the indicator values it names)) that sit on a row holding ``ent``: one
    of its cited calls shows the value (_call_entities) and printed a row
    that holds it and another value the finding names. A row a finding
    rests on, ruled out by a disposition, is a conflict to state; it never
    blocks."""
    from core.indicators import printed_rows
    low = ioc_value(ent).casefold()
    out: list[str] = []
    for fid, cited, values in findings:
        others = [v for v in values if v != low]
        if not others:
            continue
        for e in cited:
            cid = e.get("call_id")
            if cid not in shows:
                shows[cid] = _call_entities(e, own.get(cid))
            if ent in shows[cid] and any(low in r and any(v in r for v in others) for r in printed_rows(e)):
                out.append(fid)
                break
    return out


# A ruling may be demanded on a recurring, unrecorded indicator only while
# the demand can be met. The evidence itself sets the population: a capture
# of ordinary browsing shows hundreds of distinct addresses and URLs, each in
# many calls, and ruling on them one by one clears nothing because the
# evidence supplies the next set. The bound is per kind because populations
# differ by evidence class: process names saturate on any event log while
# the one URL in it stays askable. Inside a kind above the bound recurrence
# separates nothing, since broad listings repeat the noise; the shape of the
# calls does. A member seen in at least min_calls calls that each show at
# most this many of its kind and were read whole for it (a log grep, a
# targeted read) is singled out, and a dense kind's singled-out set is asked
# for whole while it fits what the sparse kinds' populations leave of the
# bound (unrecorded_evidence_indicators). Ceilings: a lead seen only in
# bulk listings stays bulk; a singled-out set beyond that room is bulk
# whole, the lead in it included; a narrow call's other members of the kind
# (a referer printed beside the URL) are singled out with it; a lead whose
# requests differ by query or path is one member per request, so its own
# variants can make its kind dense and every grep of it wide, and it stays
# bulk.
UNRECORDED_DEMAND_CAP = 12
# Only a value of a kind that carries an investigative handle is demanded:
# weight DEMAND_WEIGHT or more in _INDICATOR_WEIGHT (an address outside the
# site, a URL, a domain, a mail address, an account, a hash). A file name or
# a private address recurs in every listing, process table and log of its
# host, so recurrence says nothing of it: never a blocking demand, named in
# the bulk line (listed whole while its kind is sparse). Without this the
# demand flips onto such names whenever other noise leaves a kind sparse.
DEMAND_WEIGHT = 3


def unrecorded_demand(candidates, *, cap: int = UNRECORDED_DEMAND_CAP
                      ) -> tuple[list[dict], list[dict]]:
    """Split ``unrecorded_evidence_indicators`` output into what a gate may
    demand a ruling on and what it may only mention.

    Returns ``(demand, bulk)``, each in the ranking it was given. A value
    below DEMAND_WEIGHT is bulk. A kind with more than ``cap`` members is
    bulk but for its rows marked ``singled_out``; if the sparse kinds
    together exceed ``cap``, everything is bulk and nothing is demanded, and
    if the sparse demand and the singled-out rows together exceed it, the
    singled-out rows are bulk whole. A row without the mark is never
    singled out.
    """
    from collections import Counter

    every = list(candidates or [])
    low = [d for d in every if _indicator_weight(d["kind"], d["value"]) < DEMAND_WEIGHT]
    cands = [d for d in every if _indicator_weight(d["kind"], d["value"]) >= DEMAND_WEIGHT]
    left = Counter(d["kind"] for d in cands)
    # The producer reports how many of a kind the evidence shows; falling back
    # to what is still unrecorded keeps a hand-built list working.
    dense = {k for k in left
             if max([int(d.get("kind_population") or 0) for d in cands
                     if d["kind"] == k] + [left[k]]) > cap}
    demand = [d for d in cands if d["kind"] not in dense]
    if len(demand) > cap:
        return [], cands + low
    keep = len(demand) + sum(1 for d in cands if d["kind"] in dense and d.get("singled_out")) <= cap
    return ([d for d in cands if d["kind"] not in dense or (keep and d.get("singled_out"))],
            [d for d in cands if d["kind"] in dense and not (keep and d.get("singled_out"))] + low)


def describe_unrecorded_bulk(bulk) -> str:
    """One line for indicators mentioned but not demanded: counts per kind
    and the values seen most often."""
    from collections import Counter

    rows = list(bulk or [])
    kinds = Counter(d["kind"] for d in rows)
    # Ties broken by value so the same evidence names the same three in every
    # process, rather than following dictionary order.
    top = sorted(rows, key=lambda d: (-int(d.get("calls") or 0), str(d["value"])))[:3]
    # The values of a kind that is never demanded (unrecorded_demand), named
    # whole while their kind is sparse, so a lead among them stays in view.
    low = [d for d in rows if _indicator_weight(d["kind"], d["value"]) < DEMAND_WEIGHT
           and int(d.get("kind_population") or 0) <= UNRECORDED_DEMAND_CAP]
    return (", ".join(f"{n} {k}" for k, n in kinds.most_common())
            + "; seen most: " + ", ".join(str(d["value"]) for d in top)
            + ("; file names and private addresses, never asked for one by one: "
               + ", ".join(f"{d['value']} ({d['kind']})" for d in low) if low else ""))


def evidence_sources(case_dir: str | os.PathLike) -> dict[str, set[str]]:
    """``{rel_path: classes}`` for every searchable source in the case.

    Containers (raw disk images) are excluded: an indicator is not grepped
    out of a VMDK, it is searched in what was extracted from it.
    """
    root = Path(case_dir)
    out: dict[str, set[str]] = {}

    def _add(rel: str) -> None:
        rel = str(rel).replace("\\", "/").lstrip("./")
        if not rel or rel in out:
            return
        if is_atlas_output(rel):
            return
        classes = source_classes(rel)
        if classes & _CONTAINER_CLASSES:
            return
        out[rel] = classes

    try:
        from core.evidence_catalog import load_catalog
        catalog = load_catalog(root)
        for item in (catalog.get("evidence") or {}).values():
            if isinstance(item, dict) and item.get("path"):
                _add(str(item["path"]))
    except Exception:
        pass

    # Extracted/parsed artifacts live under analysis/ and exports/ and are
    # every bit as searchable as the originals. Walked via the case-wide
    # scanner rather than rglob: rglob will not descend a symlinked
    # directory, and real evidence is attached to a case by symlink rather
    # than copied — which made this return nothing at all on a KAPE
    # collection.
    try:
        from core.evidence_catalog import iter_case_files
        for rel, abs_p in iter_case_files(root):
            try:
                if abs_p.stat().st_size > 0:
                    _add(rel)
            except OSError:
                continue
    except Exception:  # noqa: BLE001
        pass
    return out


def _source_is_about_host(rel_path: str, host: str, case_dir=None) -> bool:
    """True when a source path belongs to ``host``: the one path matcher
    (core.evidence_links.host_of_path) over the case's hosts and ``host``,
    so a longer case label that holds it wins."""
    from core.evidence_links import host_of_path, host_of_path_on
    path = str(rel_path or "").replace("\\", "/")
    if not host_of_path_on():
        from core.forensic_citation import host_mentioned
        return host_mentioned(host, path)
    try:
        from core.forensic_citation import known_case_hosts
        hosts = list(dict.fromkeys([*(known_case_hosts(case_dir) if case_dir else []), host]))
    except Exception:  # noqa: BLE001
        hosts = [host]
    return host_of_path(case_dir, path, hosts).casefold() == str(host or "").casefold() != ""


def _table_holds(path: Path, terms: list[str]) -> set[str]:
    """The terms whose literal text the file holds: the program's one cached
    byte scan (core.indicators.file_holds), shared with the sighting lookup."""
    from core.indicators import file_holds
    return file_holds(path, terms)


def generic_fit(ioc: str, sources: dict[str, set[str]],
                root: str | os.PathLike | None) -> tuple[list[str], int]:
    """The unclassified derived tables that hold one of the indicator's
    search terms, richest first, and how many were read and hold none of
    them. Without a case root no table is read, and none is owed."""
    wanted = set(_RELEVANCE.get(ioc_type(ioc), ()))
    if "generic" not in wanted or root is None:
        return [], 0
    try:
        from core.artifact_value import artifact_score
    except Exception:  # noqa: BLE001
        def artifact_score(_n, _s=None):  # type: ignore[misc]
            return (0, "")
    terms = [t.lower() for t in _search_terms(ioc)]
    held: list[tuple[int, str]] = []
    absent = 0
    for rel, classes in sources.items():
        if classes != {"generic"} or not _derived(rel):
            continue
        if _table_holds(Path(root) / rel, terms):
            held.append((-artifact_score(rel.rsplit("/", 1)[-1])[0], rel))
        else:
            absent += 1
    return [rel for _, rel in sorted(held)], absent


def relevant_targets(
    ioc: str,
    sources: dict[str, set[str]],
    *,
    limit: int = MAX_TARGETS_PER_PIVOT,
    root: str | os.PathLike | None = None,
) -> list[str]:
    """Sources worth re-searching for this indicator: the classed sources
    and intake material of its kinds, then the unclassified derived tables
    that hold one of its search terms (generic_fit)."""
    kind = ioc_type(ioc)
    wanted = set(_RELEVANCE.get(kind, ()))
    if not wanted:
        return []
    value = ioc_value(ioc).lower()
    try:
        from core.artifact_value import artifact_score
    except Exception:  # noqa: BLE001
        def artifact_score(_n, _s=None):  # type: ignore[misc]
            return (0, "")

    hits: list[tuple[int, int, str]] = []
    for rel, classes in sources.items():
        if not (classes & wanted):
            continue
        if classes == {"generic"} and _derived(rel):
            continue
        # A host indicator is most interesting in *other* hosts' material —
        # that is what makes cross-host correlation happen.
        rank = 0
        if kind == "host":
            rank = 2 if _source_is_about_host(rel, value, root) else 1
        # Prefer sources of the indicator's primary class.
        primary = _RELEVANCE[kind][0]
        if primary in classes:
            rank -= 1
        # Within a class, richer artifacts first. Without this, "search for
        # this account" pointed at ETW RtBackup trace buffers ahead of
        # Security.evtx purely because both are eventlog-class — the value
        # model and the pivot ledger were not talking to each other
        #
        score = artifact_score(rel.rsplit("/", 1)[-1])[0]
        hits.append((rank, -score, rel))
    hits.sort()
    out = [rel for _, _, rel in hits]
    out += generic_fit(ioc, sources, root)[0]
    return out[:limit]


# ── the ledger ───────────────────────────────────────────────────────────

def _blocked_sources(case_dir: str | os.PathLike) -> dict[str, str]:
    """``{rel_path (casefolded): reason}`` for every coverage-ledger unit
    marked blocked. A source the analyst could not examine cannot be
    searched for an indicator either."""
    try:
        from core.coverage_ledger import load_ledger
        units = load_ledger(case_dir).get("units") or {}
    except Exception:  # noqa: BLE001 — a ledger problem must not stop pivots
        return {}
    return {
        str(u["path"]).replace("\\", "/").casefold(): str(u.get("note") or "")
        for u in units.values()
        if isinstance(u, dict) and u.get("status") == "blocked" and u.get("path")
    }


def refresh_pivots(
    case_dir: str | os.PathLike,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    """Re-derive pivots from current beliefs and evidence; keep statuses."""
    ledger = load_pivots(case_dir)
    prev = ledger.get("pivots") or {}
    # Each source of indicators has its own room. The analyst's hold theirs
    # before any belief exists (counted under the estate count, the
    # default; owed a search with it off, see the module docstring), so a
    # later belief never pushes them out; and a brief that describes the
    # estate (hosts, admin accounts) never pushes out what the run's own
    # findings attribute to the attacker. The operator's threat context
    # takes at most half a ledger (core.threat_context.pivot_indicators):
    # its sweep covers every row.
    analyst: dict[str, str] = {}
    try:
        from core.case_knowledge import prior_indicators
        analyst = prior_indicators(case_dir)
    except Exception:  # noqa: BLE001 — a brief problem must not stop pivots
        pass
    intel: dict[str, str] = {}
    try:
        from core.threat_context import pivot_indicators
        intel = {ioc: row_id for ioc, row_id in pivot_indicators(case_dir).items()
                 if ioc not in analyst}
    except Exception:  # noqa: BLE001
        pass
    beliefs = {ioc: origin for ioc, origin in indicators_from_beliefs(case_dir).items()
               if ioc not in analyst and ioc not in intel}
    chosen = (list(analyst.items())[:MAX_PIVOTS] + list(intel.items())
              + list(beliefs.items())[:MAX_PIVOTS])
    sources = evidence_sources(case_dir)
    blocked = _blocked_sources(case_dir)

    from core.deferred_intents import estate_count_on
    if estate_count_on():
        # The estate count (ATLAS_ESTATE_COUNT): the indicators are kept with
        # their counts and the calls that showed their rows; no search is
        # owed, so no target is built.
        kept: dict[str, Any] = {}
        for ioc, origin in chosen:
            old = prev.get(ioc) or {}
            kept[ioc] = {"origin": old.get("origin") or origin, "targets": {},
                         "counts": old.get("counts") or {}, "shown": old.get("shown") or {}}
        for ioc, old in prev.items():
            if ioc not in kept and (old.get("counts") or old.get("shown")):
                kept[ioc] = {"origin": old.get("origin", ""), "targets": {},
                             "counts": old.get("counts") or {}, "shown": old.get("shown") or {}}
        ledger["pivots"] = kept
        if persist:
            try:
                save_pivots(case_dir, ledger)
            except OSError:
                pass
        return ledger
    pivots: dict[str, Any] = {}
    for ioc, origin in chosen:
        targets = relevant_targets(ioc, sources, root=case_dir)
        if not targets:
            continue
        old = prev.get(ioc) or {}
        old_targets = old.get("targets") or {}
        reasons = dict(old.get("blocked_reasons") or {})
        statuses: dict[str, str] = {}
        for t in targets:
            status = str(old_targets.get(t) or "pending")
            if status == "pending" and t.casefold() in blocked:
                status = "blocked"
                reasons[t] = blocked[t.casefold()][:200]
            statuses[t] = status
        # A source already searched or blocked stays on the pivot even when
        # it is no longer a target: a new rule does not un-search it.
        for t, s in old_targets.items():
            if s in ("searched", "blocked") and t not in statuses:
                statuses[t] = s
        pivots[ioc] = {"origin": old.get("origin") or origin, "targets": statuses}
        if reasons:
            pivots[ioc]["blocked_reasons"] = reasons
        # Visible, not owed: the unclassified derived tables that hold none
        # of the indicator's search terms (the literal string is absent from
        # the file; nothing is said about the table's worth), and those that
        # hold one but fall beyond the target limit.
        held, absent = generic_fit(ioc, sources, case_dir)
        if absent:
            pivots[ioc]["generic_checked_absent"] = absent
        left_out = sum(1 for t in held if t not in statuses)
        if left_out:
            pivots[ioc]["generic_unowed"] = left_out
    # Never drop a pivot whose work was already done or explicitly blocked —
    # a belief being superseded does not un-search the evidence.
    for ioc, old in prev.items():
        if ioc in pivots:
            continue
        done = {t: s for t, s in (old.get("targets") or {}).items()
                if s in ("searched", "blocked")}
        if done:
            pivots[ioc] = {"origin": old.get("origin", ""), "targets": done}
            if old.get("blocked_reasons"):
                pivots[ioc]["blocked_reasons"] = old["blocked_reasons"]

    ledger["pivots"] = pivots
    if persist:
        try:
            save_pivots(case_dir, ledger)
        except OSError:
            pass
    return ledger


_REGEX_ESCAPE_RE = re.compile(r"\\([^\w])")
# A separator class as a pattern writes it: [\\/] or [/\\], once or a run.
_SEP_CLASS_RE = re.compile(r"\[(?:\\/|/\\)\]\+?")


def _fold(s: str) -> str:
    """A value, a cell or a call text in one spelling: lower case, every run
    of slashes and backslashes one ``/`` (the ledger writes ``/``, a
    Windows record ``\\``)."""
    return re.sub(r"[\\/]+", "/", str(s or "").lower())


def _as_written(src: str) -> str:
    """A search text as the analyst wrote it: lower case, the regex escapes
    taken off, a separator class and every run of separators one ``/``
    (``temp[\\/]+svchost\\.exe`` reads ``temp/svchost.exe``). The caller
    undoes JSON's doubled backslashes first."""
    return _fold(_SEP_CLASS_RE.sub("/", _REGEX_ESCAPE_RE.sub(r"\1", str(src or "").lower())))


def _indicator_searched(ioc: str, text: str) -> bool:
    """Does the call text (read by ``_as_written``) search for this indicator?

    Exact term, or every name part of it, or any log-side form of a host
    ("srv01" searches CORP-SRV01).
    """
    terms = [_fold(t) for t in _search_terms(ioc)]
    if any(t in text for t in terms):
        return True
    kind = ioc_type(ioc)
    if kind == "host":
        try:
            from core.forensic_citation import host_name_forms
            if any(f in text for f in host_name_forms(ioc_value(ioc))):
                return True
        except Exception:  # noqa: BLE001
            pass
    for t in terms:
        parts = [x for x in re.split(r"[^a-z0-9]+", t) if len(x) >= 3 and not x.isdigit()]
        if len(parts) >= 2 and all(x in text for x in parts):
            return True
    return False


def _target_searched(target: str, text: str) -> bool:
    """Does the call text name this source — as written, by basename, or by
    the stem a parsed product of it carries (Security.evtx → Security.csv)?"""
    low = _fold(target)
    if low in text:
        return True
    base = low.rsplit("/", 1)[-1]
    if base and base in text:
        return True
    stem = base.rsplit(".", 1)[0] if "." in base else ""
    return bool(stem) and len(stem) >= 4 and stem in text


# A search result that says it stopped early: a table search at its hit cap
# or at its row bound saw only the rows before it.
_STOPPED_EARLY_RE = re.compile(r'"(?:hit_cap_reached|scan_capped)"\s*:\s*true')
# The kinds whose value is a folder (an account: its domain) and a name,
# which a record writes in one cell or in two (a format fact).
_JOINED_KINDS = ("path", "reg", "account")
# A component's edge: no word character, dot, dollar, tilde, at or dash
# beside it, so temp/x.exe is not found in mytemp/x.exe or x.exe.mui.
_EDGE = r"[\w.$~@-]"
# strings.grep's default minimum string length (tools/strings_tools.py): a
# larger one leaves the shorter strings out of the search.
_STRINGS_MIN_LENGTH = 4


def _parts(ioc: str) -> tuple[str, str] | None:
    """``(last folder, name)`` of a path or a registry key, ``(domain,
    user)`` of an account, ``(segment before the name, name)`` of a URL
    with a path, folded; None for any other indicator or one with no
    folder."""
    kind = ioc_type(ioc)
    if kind not in (*_JOINED_KINDS, "url"):
        return None
    comps = [c for c in _fold(ioc_value(ioc)).split("/") if c]
    if len(comps) < (3 if kind == "url" else 2):
        return None
    return comps[-2], comps[-1]


def _at_drive_root(ioc: str) -> bool:
    """Is this a path whose folder is a drive (``c:/x.exe``)? A table of a
    volume's files writes that folder as the volume's root (".", "\\"),
    never as the drive, so a search of the drive and the name that finds
    no row rules nothing out there; only a search of the name alone does
    (``_probe_finds``, ``_split_probe``). Ceiling: such a path is shown
    only by a row that writes the drive, so a file table's root row
    (FileName x.exe, ParentPath ".") does not credit it."""
    parts = _parts(ioc) if ioc_type(ioc) == "path" else None
    return bool(parts) and re.fullmatch(r"[a-z]:", parts[0]) is not None


def _shortened(ioc: str) -> bool:
    """Is the indicator searched by a shorter term than its value (a path,
    a key or an account by its name, a URL by its host)? Then a
    hit on that term alone does not show it."""
    value = ioc_value(ioc)
    return any(t != value for t in _search_terms(ioc))


def _bounded(term: str, cell: str) -> bool:
    return re.search(f"(?<!{_EDGE}){re.escape(term)}(?!{_EDGE})", cell) is not None


def _folded_cells(row: Any) -> list[tuple[str, str]]:
    """``(column, folded text)`` of a row's cells (core.table_rows.cells_of);
    a strings line is read after its byte-offset mark."""
    from core.table_rows import cells_of
    from core.tool_result_view import _OFFSET_MARK_RE
    if isinstance(row, str):
        m = _OFFSET_MARK_RE.match(row)
        return [("", _fold(row[m.end():] if m else row))]
    return [(c.lower(), _fold(t)) for c, t in cells_of(row)]


def _cells_show(ioc: str, cells: list[tuple[str, str]], text_row: bool, *, exact: bool = False) -> bool:
    """Do a row's cells show this indicator? A path, a key, an account or a
    URL searched by a shorter term: a cell holds its value whole, or (not
    ``exact``) its last folder and name (``temp/x.exe`` inside a full path),
    or the name is a cell of its own and another cell ends in the folder
    (a file table's FileName and ParentPath, a key and a value name, a
    domain and a user), or a text row writes the folder and the name a few
    signs apart (``Run: Updater``), or an account's ``user@domain``; each
    part at a component edge. Any other indicator: one of its terms in a
    cell, or a log-side form of a host.
    Ceilings: a same-named folder elsewhere credits (Local\\Temp for
    Windows\\Temp, HKCU Run for HKLM Run); a UPN whose realm is not the
    ledger's credits nothing; a row the view showed is read whole, so the
    binding part may lie outside the view's kwic window."""
    texts = [t for _c, t in cells]
    parts = _parts(ioc) if _shortened(ioc) else None
    if parts is None:
        terms = [_fold(t) for t in _search_terms(ioc)]
        if any(t in c for t in terms for c in texts):
            return True
        if ioc_type(ioc) == "host":
            try:
                from core.forensic_citation import host_name_forms
                forms = host_name_forms(ioc_value(ioc))
            except Exception:  # noqa: BLE001
                return False
            return any(f in c for f in forms for c in texts)
        return False
    full = _fold(ioc_value(ioc)).rstrip("/")
    if any(_bounded(full, c) for c in texts):
        return True
    if exact:
        return False
    folder, name = parts
    if any(_bounded(folder + "/" + name, c) for c in texts):
        return True
    if ioc_type(ioc) == "account" and any(_bounded(name + "@" + folder, c) for c in texts):
        return True
    if text_row:
        return any(re.search(f"(?<!{_EDGE}){re.escape(folder)}[^\\w/]{{1,4}}{re.escape(name)}(?!{_EDGE})", c)
                   for c in texts)
    at = [i for i, c in enumerate(texts) if c.strip().strip("/") == name]
    return any(j not in at and c.strip().rstrip("/").rsplit("/", 1)[-1] == folder
               for j, c in enumerate(texts)) if at else False


def _row_shows(ioc: str, row: Any, *, exact: bool = False) -> bool:
    """Does this row (a dict or a text line) show the indicator
    (``_cells_show``)?"""
    return _cells_show(ioc, _folded_cells(row), isinstance(row, str), exact=exact)


def _layout_of(cells: list[tuple[str, str]], name: str) -> tuple[str, list[str]]:
    """How a row writes a searched name: "joined" when a cell holds it after
    a separator (the path, key or account written whole), "split" with the
    columns that hold it as a cell of its own when no cell holds it
    joined, "" when neither."""
    rx = re.compile("/" + re.escape(name) + f"(?!{_EDGE})")
    if any(rx.search(t) for _c, t in cells):
        return "joined", []
    cols = [c for c, t in cells if t.strip().strip("/") == name]
    return ("split", cols) if cols else ("", [])


def _finds_everywhere(rx: re.Pattern, s: str, *, seps: bool) -> bool:
    """Does ``rx`` find ``s`` however a record writes it: bare, inside a
    cell (after a separator or a space, before a sign), upper-cased, and
    with either separator (``seps``)?"""
    for f in ({s, s.replace("/", "\\")} if seps else {s}):
        for g in (f, f.upper()):
            for pre in ("", "x/", "x\\", "x "):
                for post in ("", " x", ":", '"'):
                    if not rx.search(pre + g + post):
                        return False
    return True


@functools.lru_cache(maxsize=4096)
def _probe_finds(ioc: str, probe: str) -> str | None:
    """What a search for ``probe`` (a regex, matched case-insensitively as
    table.grep and strings.grep match by default) that found no row says of
    this indicator: "part" when it finds the indicator's name in every
    spelling, so no row holds the indicator; "joined" when it finds the
    folder (an account: the domain) and the name written together but not
    the name alone, which settles only a source that writes them joined
    (never a path at a drive's root, ``_at_drive_root``); None when it can
    miss a record of the indicator. It must find the
    test string bare and inside a cell, with either separator and
    upper-cased, so an anchor, a lookaround, a case-sensitive group or a
    folder written with one separator (``c:/windows/temp[\\/]+x.exe``,
    ``corp/jdoe``) settles nothing. Any other indicator: the probe must find
    its value the same way; a URL is tested on its value whole."""
    try:
        rx = re.compile(str(probe), re.IGNORECASE)
    except (re.error, TypeError, ValueError, OverflowError, RecursionError):
        return None
    kind = ioc_type(ioc)
    parts = _parts(ioc) if kind in _JOINED_KINDS else None
    if parts:
        if not _finds_everywhere(rx, parts[0] + "/" + parts[1], seps=True):
            return None
        if _finds_everywhere(rx, parts[1], seps=True):
            return "part"
        return None if _at_drive_root(ioc) else "joined"
    value = ioc_value(ioc).lower()
    return "part" if value and _finds_everywhere(rx, value, seps=kind in _JOINED_KINDS) else None


def _split_probe(ioc: str, items: list[tuple[str, str]]) -> str | None:
    """The name column of a table_query whose items are two ``~`` items on
    two columns, one finding the indicator's name alone and the other its
    folder (an account: its domain) and not the name; None otherwise. The
    caller settles on it only when a split row of the source held the name
    in that column. Ceiling: the folder item's column is not checked, so a
    folder searched in a column that holds no folder settles on zero rows."""
    parts = _parts(ioc) if ioc_type(ioc) in _JOINED_KINDS else None
    if not parts or len(items) != 2 or items[0][0] == items[1][0] or _at_drive_root(ioc):
        return None
    folder, name = parts

    def finds(src: str, s: str) -> bool:
        try:
            return _finds_everywhere(re.compile(src, re.IGNORECASE), s, seps=True)
        except (re.error, RecursionError, OverflowError):
            return False
    for (nc, nr), (_fc, fr) in ((items[0], items[1]), (items[1], items[0])):
        if finds(nr, name) and finds(fr, folder) and not finds(fr, name):
            return nc
    return None


def _call_args(blob: str) -> tuple[str, dict]:
    """``(tool, arguments)`` of the call text ``<tool> <json arguments>``;
    an argument text that does not parse gives no arguments."""
    s = str(blob or "").strip()
    tool, _sp, rest = s.partition(" ") if not s.startswith("{") else ("", "", s)
    try:
        args = json.JSONDecoder().raw_decode(rest.strip())[0] if rest.strip()[:1] == "{" else {}
    except ValueError:
        args = {}
    return tool, args if isinstance(args, dict) else {}


def _off(v: Any) -> bool:
    return v is False or str(v).strip().lower() in ("false", "0", "no")


class _Call:
    """What one call and its result say about the indicators it names,
    read once per call.

    The rows: ``shown`` (the toolbox's in-memory records, agent.toolbox
    take_shown_records: the shown ones and every returned one) when the
    caller has them; else, with the view's annotation on the trace entry,
    its view_terms_shown membership; else the records of the result text
    (core.shown_rows.records_of_text). A result is complete when it
    returned and showed every row its search matched: no hit cap, no row
    bound, no cut, every returned row shown. Absence comes from the result's
    no-row lists (terms_with_no_row, alternatives.unmatched; the payload's
    own with ``shown``, as the view may clip its copy), on a complete
    result also from the call's own pattern (table.grep, strings.grep) and
    table_query's ``~`` items, and from a count-only result (table.grep
    ``sources=``) per table and term; never from a call that narrowed its
    search (a time window, a sheet, case-sensitive matching, a larger
    strings minimum length, a table_query read on one table of a database
    or a workbook). A table_query proves no absence of an indicator that is
    not shortened (each item reads one column). Zeros in strings.grep's
    matches_by_pattern are not read, so a stopped-early strings result
    settles no term of its own. A ``_row`` repeated across the sheets of a
    multi-sheet search names a shown row on each."""

    def __init__(self, blob: str, result: str, shown):
        from core import shown_rows as S
        from core.call_memo import trace_call_id_of
        self.tool, self.args = _call_args(blob)
        self.cid = trace_call_id_of(result or "") or "?"
        data, cut, _head = S.parse_text(result or "")
        d = self.data = data if isinstance(data, dict) else {}
        tool = self.tool.lower()
        self.strings = "strings" in tool and tool.endswith("grep")
        self.grep = self.strings or ("table" in tool and tool.endswith("grep"))
        self.query = tool.endswith("table_query")
        self.note = None
        if shown is not None:
            self.records, self.returned = list(shown[0] or []), shown[1]
            all_shown = self.returned is not None and len(self.records) >= len(self.returned)
        else:
            self.note = _view_annotation(result)
            if self.note is not None:
                self.records, self.returned = None, None
                all_shown = bool(self.note.get("view_complete"))
            else:
                rows = S.records_of_text(result or "")
                if (self.grep or self.query) and data is None:
                    rows = None        # a search tool's result is JSON: a text that is not names no row list
                self.records, self.returned = list(rows or []), rows
                all_shown = rows is not None
        capped = bool(_STOPPED_EARLY_RE.search(result or ""))
        a = self.args
        try:
            min_len = int(a.get("min_length") or _STRINGS_MIN_LENGTH)
        except (TypeError, ValueError):
            min_len = _STRINGS_MIN_LENGTH + 1
        self.scoped = bool(a.get("time_start") or a.get("time_end") or a.get("sheet")) \
            or _off(a.get("ignore_case", True)) or _off(a.get("case_insensitive", True)) \
            or (self.strings and min_len > _STRINGS_MIN_LENGTH) or (self.query and bool(d.get("sheet")))
        self.counts: list[tuple[str, str, int]] = []
        if self.grep and isinstance(d.get("counts"), list) and S.shown_records(d) is None:
            for c in d["counts"]:
                if not isinstance(c, dict) or c.get("error") or c.get("scan_capped"):
                    continue
                for t in c.get("terms") if isinstance(c.get("terms"), list) else []:
                    try:
                        self.counts.append((_fold(c.get("path")), str(t["term"]), int(t.get("rows") or 0)))
                    except (KeyError, TypeError, ValueError):
                        continue
        # The view's annotation already says whether the search stopped at
        # its cap (core.tool_result_view: view_complete).
        self.complete = not cut and all_shown and (self.note is not None or not capped)
        # The call ran over its whole source and is not one whose pattern or
        # items say what it looked for (a shell command): an unshortened
        # indicator it names is searched there, as before.
        self.whole = not capped and not cut and not self.counts and (all_shown or self.returned is None) \
            and not (self.grep or self.query)
        # The payload's own no-row lists (handed over with the records) when
        # the caller has them: the view may clip its copy into one string.
        handed = shown[2] if shown is not None and len(shown) > 2 and isinstance(shown[2], list) else []
        self.no_row = S.no_row_terms(d) + [t for t in handed if isinstance(t, str)]
        pats = a.get("pattern") if self.grep else None
        self.patterns = ([p for p in pats if isinstance(p, str) and p] if isinstance(pats, list)
                         else [pats] if isinstance(pats, str) and pats else [])
        self.items: list[tuple[str, str]] | None = None
        if self.query and isinstance(a.get("where"), list) and a["where"]:
            try:
                from tools.tabular import split_where_item
                split = [split_where_item(w) for w in a["where"]]
            except Exception:  # noqa: BLE001 - an item the tool would refuse proves nothing
                split = []
            if split and all(op == "~" for _c, op, _v in split):
                self.items = [(str(c).strip().lower(), v) for c, op, v in split]
        self._rec_cells = None
        self._ret_cells = None

    def record_cells(self) -> list[tuple[list, bool]]:
        if self._rec_cells is None:
            self._rec_cells = [(_folded_cells(r), isinstance(r, str)) for r in self.records or []]
        return self._rec_cells

    def returned_cells(self) -> list[tuple[list, bool]]:
        if self._ret_cells is None:
            self._ret_cells = [(_folded_cells(r), isinstance(r, str)) for r in self.returned or []]
        return self._ret_cells

    def name_rows_joined(self, name: str) -> bool:
        """Does every returned text line that holds ``name`` hold it after a
        separator, so that each says which folder its name is in? A line
        with the name alone (a strings line over a raw structure) is a
        fragment whose folder lies in bytes it does not carry. A table row
        is read whole: a returned and shown row holding the name and no
        folder (a journal's Name and ParentEntryNumber, a FileName-only
        table) is all that table can say of the indicator. Ceilings: a table
        of extracted strings (an offset and a string column) is read as a
        table; on a table that writes no folder, a name with more rows than
        one call returns and shows stays owed."""
        return all(_layout_of(cells, name)[0] == "joined" for cells, text_row in self.returned_cells()
                   if text_row and any(_bounded(name, t) for _c, t in cells))

    def shows(self, ioc: str, *, exact: bool = False) -> bool:
        if self.records is not None:
            return any(_cells_show(ioc, cells, text_row, exact=exact) for cells, text_row in self.record_cells())
        if self.note is not None:
            shown = {_as_written(str(t)) for t in self.note.get("view_terms_shown") or []}
            return any(_fold(t) in shown for t in _search_terms(ioc))
        return False


def _note_layout(ledger: dict, searched: list, targets: set, call: _Call) -> bool:
    """Record per searched source and kind how its returned rows write a
    searched name (``_layout_of``): ``joined`` and ``split`` hold the first
    call that showed each, ``split_cols`` the columns a split name sat in.
    A table row counts for every name of the kind (a column writes each row
    alike); a text line only for the name it holds (``text[name]``), since
    a raw file writes one name whole in one place and alone in another.
    Rows returned count, shown or not: the layout is the source's. First
    evidence: a split row first returned after a joined settle does not
    reopen that pair. Ceiling: text lines are judged by the ones returned,
    so a capped name search whose lines all write the name whole lets a
    narrowed no-row settle though a later line may write it alone. A
    source is one the call names (``_target_searched``) or reaches through
    a table parsed from it (``_parsed_sources``), so a parsed table carries
    its record to its source, with the table itself as ``table`` (the
    first one), which the settling act names (``_settling_act``)."""
    names = {(ioc_type(i), p[1]) for i, _e in searched
             if ioc_type(i) in _JOINED_KINDS and (p := _parts(i)) and _shortened(i)}
    if not names or not targets or not call.returned:
        return False
    from core.coverage_ledger import _norm_rel
    table = _norm_rel(str(call.args.get("path") or call.args.get("file_path") or ""))
    seen: dict[tuple[str, str], list] = {}
    for cells, text_row in call.returned_cells():
        joined_text = " ".join(t for _c, t in cells)
        for kind, name in names:
            if name not in joined_text:
                continue
            how, cols = _layout_of(cells, name)
            if how:
                rec = seen.setdefault((kind, name if text_row else ""), [False, False, set()])
                rec[0] = rec[0] or how == "joined"
                if how == "split":
                    rec[1] = True
                    rec[2].update(cols)
    changed = False
    layout = ledger.setdefault("layout", {})
    for target in targets:
        for (kind, line_name), (joined, split, cols) in seen.items():
            rec = layout.setdefault(target, {}).setdefault(kind, {})
            if line_name:
                rec = rec.setdefault("text", {}).setdefault(line_name, {})
            for key, on in (("joined", joined), ("split", split)):
                if on and key not in rec:
                    rec[key], changed = call.cid, True
            if not line_name and cols - set(rec.get("split_cols") or []):
                rec["split_cols"], changed = sorted(cols | set(rec.get("split_cols") or [])), True
            if not line_name and table and "table" not in rec and not _names_source(target, _fold(table)):
                rec["table"], changed = table, True
    return changed


def _layout_rec(layout: dict, target: str, ioc: str) -> dict:
    """What a source has shown of this indicator's layout: its table rows'
    record for the kind, with its text lines' record for the indicator's
    name joined in (``_note_layout``)."""
    rec = dict((layout.get(target) or {}).get(ioc_type(ioc)) or {})
    parts = _parts(ioc)
    line = (rec.pop("text", None) or {}).get(parts[1] if parts else "") or {}
    for key in ("joined", "split"):
        rec[key] = rec.get(key) or line.get(key)
    return rec


def _names_source(target: str, path: str) -> bool:
    """Is ``path`` (folded, as a result names a file) the target itself
    rather than a file that shares its name or stem?"""
    t = _fold(target).strip("/")
    return bool(t) and (path == t or path.endswith("/" + t))


def _verdict(ioc: str, target: str, call: _Call, layout: dict) -> tuple[str, dict | None]:
    """("settle", None) when the call settles this pair: a shown row shows
    the indicator, or the call proves its absence there; ("hold", need)
    when it proves absence only for a source whose layout is not known yet
    (a joined probe on a source with no joined or split row seen, a
    two-column table_query before a split row named its name column); else
    ("", None). A shortened indicator with no probe (a shell grep) settles
    only by a shown row; a complete search of its name settles it unless a
    returned text line holds the name without its folder
    (``_Call.name_rows_joined``). A count binds to the table it counted."""
    if call.shows(ioc):
        return "settle", None
    if call.scoped:
        return "", None
    rec = _layout_rec(layout, target, ioc)
    hold: dict | None = None

    def proves(how: str | None, col: str = "") -> bool:
        nonlocal hold
        if how == "part":
            return True
        if how == "joined":
            if rec.get("joined") and not rec.get("split"):
                return True
            if not rec.get("joined") and not rec.get("split") and hold is None:
                hold = {"need": "joined", "cid": call.cid}
        elif how == "split":
            if col in (rec.get("split_cols") or []):
                return True
            if hold is None:
                hold = {"need": "split", "col": col, "cid": call.cid}
        return False
    for probe in call.no_row:
        if proves(_probe_finds(ioc, probe)):
            return "settle", None
    parts = _parts(ioc) if ioc_type(ioc) in _JOINED_KINDS else None
    for probe in call.patterns if call.complete else []:
        how = _probe_finds(ioc, probe)
        # The search found and showed every row holding the name and none
        # shows the indicator: that rules it out unless a text line holds
        # the name without its folder.
        if how == "part" and parts and not call.name_rows_joined(parts[1]):
            how = None
        if proves(how):
            return "settle", None
    if call.complete and call.items is not None:
        col = _split_probe(ioc, call.items)
        if col and proves("split", col):
            return "settle", None
    # A count binds to the table it counted: the target's own count decides
    # it; a target counted only through a same-named or parsed table needs
    # every such count at zero.
    counts = [c for c in call.counts if _target_searched(target, c[0])]
    counts = [c for c in counts if _names_source(target, c[0])] or counts
    for term in dict.fromkeys(t for _p, t, _n in counts):
        if not any(n for _p, t, n in counts if t == term) and proves(_probe_finds(ioc, term)):
            return "settle", None
    if call.whole and not _shortened(ioc):
        return "settle", None
    return ("hold", hold) if hold else ("", None)


def _release_held(ledger: dict, pivots: dict) -> list[str]:
    """Settle the held pairs whose source now shows the layout their probe
    needed; drop the ones that can no longer settle that way or are no
    longer owed."""
    held = ledger.get("held") or {}
    layout = ledger.get("layout") or {}
    closed: list[str] = []
    for ioc in list(held):
        per = held[ioc] if isinstance(held[ioc], dict) else {}
        entry = pivots.get(ioc) or {}
        for target in list(per):
            need = per[target] if isinstance(per[target], dict) else {}
            if (entry.get("targets") or {}).get(target) != "pending":
                del per[target]
                continue
            rec = _layout_rec(layout, target, ioc)
            if need.get("need") == "joined":
                ok, dead = bool(rec.get("joined")) and not rec.get("split"), bool(rec.get("split"))
            else:
                ok, dead = need.get("col") in (rec.get("split_cols") or []), False
            if ok:
                entry["targets"][target] = "searched"
                closed.append(f"{ioc} -> {target}")
            if ok or dead:
                del per[target]
        if not per:
            del held[ioc]
    return closed


def _capped_result_hint() -> str:
    """How the nudge describes a table.grep result that stopped at its hit
    limit, by the keys the result the model holds carries: the compact
    view's term lines and absence lists when the view is on; with it off,
    the raw counted result (terms, terms_with_no_row) when the table survey
    is on (tools.tabular, ATLAS_TABLE_SURVEY), else the alternatives
    block."""
    from core.envfile import env_flag
    from core.tool_result_view import _view_on
    if _view_on():
        return ("A table.grep result that stops at its hit limit says per term how many "
                "rows it has (terms) and which terms no row of the whole file holds "
                "(terms_with_no_row): those are settled for that source, a path, key or "
                "account by its name having no row. A term with rows that were not shown "
                "(terms_matched_not_returned) and the terms the result could not settle "
                "(terms_not_settled) are still owed: search such a term alone "
                "(pattern=<term>), a path, key or account name by its narrowed form.")
    if env_flag("ATLAS_TABLE_SURVEY"):
        return ("A table.grep result that stops at its hit limit (hit_cap_reached) lists "
                "each term with its rows in the whole file (terms) and the terms no row of "
                "the whole file holds (terms_with_no_row): those are settled for that "
                "source, a path, key or account by its name having no row. A term whose "
                "rows the hits do not show is still owed: search it alone (pattern=<term>), "
                "a path, key or account name by its narrowed form.")
    return ("A table.grep result that stops at its hit limit lists the pattern's "
            "alternatives: one it calls unmatched is settled for that source (no row of "
            "the whole file holds it; a path, key or account by its name), one it calls "
            "matched is settled when a shown row holds it (a path, key or account: its "
            "folder or domain and its name), and the unresolved ones, left when the scan "
            "stopped at its row bound, are still owed: search that file with "
            "strings.grep, a matched name no shown row holds by its narrowed form.")


def _view_annotation(result: str) -> dict | None:
    """The trace annotation of the view the model saw (view_terms_shown,
    view_complete), reached through the call id stamped on the result; None
    when the result carries no id or the entry no annotation."""
    try:
        from core.call_memo import trace_call_id_of
        from core.execution_log import log
        cid = trace_call_id_of(result or "")
        entry = (log.index().by_call_id or {}).get(int(cid)) if cid else None
    except Exception:  # noqa: BLE001
        return None
    if isinstance(entry, dict) and isinstance(entry.get("view_terms_shown"), list):
        return entry
    return None


def _parsed_sources(case_dir, blob: str, pending: set[str]) -> set[str]:
    """The sources of ``pending`` a call reaches through a table it names
    (a path under analysis/ or exports/) that was parsed from them: the
    table's last parse names it as its output in its ``processed`` stamp
    (tools.eztools._stamp_files: the table a parse wrote and the files it
    read), under no filter, as the one table of its records (no
    ``records_split``: a parser that splits a request over several CSVs,
    JLECmd's automatic and custom lists, names only the first) and with
    rows of the source or no count, and no other call wrote the table
    after it (the output ledger,
    core.provenance.record_outputs, where it records the file). Such a
    table holds every record of its source, so a search of it is a search
    of the source, as the stem rule of ``_target_searched`` has it for a
    table named after its source (Security.evtx -> Security.csv); a raw
    file's table rarely is ($MFT -> mft.csv). The stamp binds one table
    to the files of one parse, so a folder that holds the tables of
    several sources relates each to its own. Ceiling: a table written by a
    parser that stamps nothing (tools.eztools._stamp_files names them) or
    by a split parse reaches its source by the stem rule or the source's
    own read alone, even a file whose records all went to the named table
    (a split parse relates none of its files), and a count-only search
    (``sources=``) binds by that rule too (``_verdict``)."""
    try:
        from core.coverage_ledger import _DERIVED_ROOTS, _blob_paths, _norm_rel
        outs = {p for p in (_norm_rel(x) for x in _blob_paths(blob)) if p.startswith(_DERIVED_ROOTS)}
        if not outs or not pending:
            return set()
        from core.execution_log import trace_entries
        last: dict[str, tuple[Any, dict]] = {}
        for e in trace_entries(case_dir) or ():
            stamp = e.get("processed") if e.get("type") == "tool_call" else None
            if isinstance(stamp, dict) and str(stamp.get("output") or "") in outs:
                last[str(stamp["output"])] = (e.get("call_id"), stamp)
        if not last:
            return set()
        from core.provenance import load_ledger
        written = load_ledger(case_dir)
        files = [str(f.get("path") or "") for out, (cid, stamp) in last.items()
                 if not stamp.get("filter") and not stamp.get("records_split")
                 and (written.get(out) or {}).get("rewritten_by") in (None, cid)
                 for f in stamp.get("files") or () if isinstance(f, dict) and f.get("rows") != 0]
        if not files:
            return set()
        from core.evidence_identity import identify, identities_of
        read = identities_of(case_dir, files)
        return {t for t in pending if identify(case_dir, t) & read}
    except Exception:  # noqa: BLE001 - a relation that cannot be read credits nothing
        return set()


def observe_search(
    case_dir: str | os.PathLike,
    *,
    blob: str,
    result: str = "",
    persist: bool = True,
    shown: tuple[list, list | None, list[str]] | None = None,
    notes: list[str] | None = None,
) -> list[str]:
    """Mark pivots searched from one tool call's arguments/command text.

    A pivot-target pair counts as searched when a single tool call mentions
    both the indicator and the target — that is exactly the shape of
    "grep this indicator in that source" — and the call shows the
    indicator or proves it absent there (``_Call``, ``_verdict``). A search
    that stopped early searched only part of the source: of the indicators
    it names, only those a shown row shows or its no-row lists rule out
    count, and the rest stay owed. A path, a key or an account searched by
    its name is shown only by a row that holds its folder and its name
    (``_cells_show``). ``shown``: the records the call showed and returned
    and the payload's no-row terms (agent.toolbox.take_shown_records);
    without it the result is read as
    ``_Call`` describes. ``notes``: given a list, a pair this call searched
    and left owed, on a source that has shown how it writes the indicator,
    gets a line naming the search that settles it there (``_owed_notes``),
    for the loop to append to the call's result. A call reaches a source
    it names (``_target_searched``) or one a table it names was parsed
    from (``_parsed_sources``).
    """
    # The call is read the way an analyst wrote it: a regex escape is not
    # part of the indicator ("10\\.0\\.0\\.5" searches 10.0.0.5), and a
    # search over what was parsed out of a source (Security.csv) is a
    # search of that source (Security.evtx). Otherwise a pivot stays pending
    # through any number of such searches and is asked for again.
    # JSON-serialised arguments double every backslash; undo that first.
    text = _as_written((blob or "").lower().replace("\\\\", "\\"))
    if not text:
        return []
    ledger = load_pivots(case_dir)
    pivots = ledger.get("pivots") or {}
    call = _Call(blob, result, shown)
    from core.deferred_intents import estate_count_on
    if estate_count_on():
        return _observe_shown(case_dir, ledger, pivots, text, blob, call, persist)
    searched = [(ioc, e) for ioc, e in pivots.items() if _indicator_searched(ioc, text)]
    targets = {t for e in pivots.values() for t in (e.get("targets") or {}) if _target_searched(t, text)}
    unnamed = {t for _i, e in searched for t, s in (e.get("targets") or {}).items()
               if s == "pending" and t not in targets}
    if unnamed:
        targets |= _parsed_sources(case_dir, blob, unnamed)
    changed = _note_layout(ledger, searched, targets, call) if searched else False
    layout = ledger.get("layout") or {}
    held = ledger.get("held") if isinstance(ledger.get("held"), dict) else {}
    closed: list[str] = []
    owed: dict[str, list[str]] = {}
    for ioc, entry in searched:
        for target, status in list((entry.get("targets") or {}).items()):
            if status != "pending" or target not in targets:
                continue
            how, need = _verdict(ioc, target, call, layout)
            if how == "settle":
                entry["targets"][target] = "searched"
                closed.append(f"{ioc} -> {target}")
                (held.get(ioc) or {}).pop(target, None)
            elif how == "hold" and target not in (held.get(ioc) or {}):
                ledger.setdefault("held", held).setdefault(ioc, {})[target] = need
                changed = True
            elif how == "":
                owed.setdefault(target, []).append(ioc)
    if notes is not None:
        for target, iocs in owed.items():
            notes += _owed_notes(layout, target, iocs)
    closed += _release_held(ledger, pivots)
    if (closed or changed) and persist:
        try:
            save_pivots(case_dir, ledger)
        except OSError:
            pass
    return closed


def _observe_shown(case_dir, ledger: dict, pivots: dict, text: str, blob: str, call: _Call,
                   persist: bool) -> list[str]:
    """Under the estate count, a search shows an indicator's rows on a
    source when a row it showed holds the indicator (``_Call.shows``), a
    path, a key or an account by its full value, what the count counted
    (tools.tabular's full count; the component edge is the one difference).
    Recorded as ``shown[source] = call id``."""
    from core.coverage_ledger import _blob_paths
    paths = _blob_paths(blob or "")
    if not paths:
        return []
    source = paths[0].replace("\\", "/")
    closed: list[str] = []
    for ioc, entry in pivots.items():
        if not _indicator_searched(ioc, text) or not call.shows(ioc, exact=True):
            continue
        shown = entry.setdefault("shown", {})
        if source not in shown:
            shown[source] = call.cid
            closed.append(f"{ioc} -> {source}")
    if closed and persist:
        try:
            save_pivots(case_dir, ledger)
        except OSError:
            pass
    return closed


def record_counts(case_dir: str | os.PathLike, counts: dict[str, dict],
                  names: dict[str, dict] | None = None) -> None:
    """Store an estate count on the ledger: ``counts[ioc][source]``, and the
    names an address's authentication rows give (``names[ioc][source]``,
    tools.tabular._address_names)."""
    ledger = load_pivots(case_dir)
    pivots = ledger.setdefault("pivots", {})
    for ioc, per in counts.items():
        entry = pivots.setdefault(ioc, {"origin": "", "targets": {}})
        entry.setdefault("counts", {}).update(per)
    for ioc, per in (names or {}).items():
        pivots.setdefault(ioc, {"origin": "", "targets": {}}).setdefault("names", {}).update(per)
    save_pivots(case_dir, ledger)


def _merged_names(per_source: dict[str, dict]) -> list[dict[str, Any]]:
    """One row per name across the tables (rows summed, span widened, the
    logging-host mark kept when any table set it), most rows first."""
    out: dict[str, dict[str, Any]] = {}
    for data in (per_source or {}).values():
        for n in (data or {}).get("names") or []:
            m = out.setdefault(n["name"], {"name": n["name"], "cells": [], "rows": 0, "first": "", "last": "",
                                           "logging_host": False})
            m["rows"] += int(n.get("rows") or 0)
            if n.get("cell") and n["cell"] not in m["cells"]:
                m["cells"].append(n["cell"])
            if n.get("first") and (not m["first"] or n["first"] < m["first"]):
                m["first"] = n["first"]
            m["last"] = max(m["last"], str(n.get("last") or ""))
            m["logging_host"] = m["logging_host"] or bool(n.get("logging_host"))
    return sorted(out.values(), key=lambda x: (-x["rows"], x["name"]))


def names_text(per_source: dict[str, dict], limit: int = 4) -> str:
    """The count line's candidates for an unbound address: each name as
    written (an account with its "$"), the cell it stood in, its rows and
    span, the logging host's own name marked; never a binding."""
    rows = _merged_names(per_source)
    if not rows:
        return ""

    def one(n: dict[str, Any]) -> str:
        kind = "account of computer-account form, " if n["name"].endswith("$") else ""
        span = f" {n['first'][:16]} .. {n['last'][:16]}" if n["first"] and n["last"] and n["first"] != n["last"] else (
            f" {n['first'][:16]}" if n["first"] else "")
        own = "; the logging host's own name" if n["logging_host"] else ""
        return f"{n['name']} ({kind}{'/'.join(n['cells'])}, {n['rows']} rows{span}{own})"
    more = f"; and {len(rows) - limit} more" if len(rows) > limit else ""
    return ("; no host bound, names in its authentication rows (candidates, not a binding): "
            + "; ".join(one(n) for n in rows[:limit]) + more)


def unbound_addresses(case_dir: str | os.PathLike, entries: list | None = None) -> list[dict[str, Any]]:
    """The private addresses (core.indicators.is_private_ip) of the pivot
    ledger no own-asset source binds to a host and no live disposition
    rules out (_ruled_by: it names the address and a call it cites showed
    or searched it): ``[{address, candidates: [{name, rows, logging_host,
    case_host, profile, reason}], cited_by: [current claim ids]}]``. An
    address such a disposition rules out that a current claim cites stays,
    with ``ruled_by: {call, reason}`` (the disposition's clause). A candidate's
    ``case_host`` is the case label its name resolves to (core.
    evidence_links.case_host_for; an account by its name without "$"),
    ``profile`` whether that host has a baseline profile, ``reason`` the
    stored reason it has none (core.baseline). The list the work order's
    line, the Evidence Gaps line and later readers share."""
    from core.indicators import is_private_ip
    pivots = load_pivots(case_dir).get("pivots") or {}
    ips = {ioc: ioc_value(ioc) for ioc in pivots if ioc_type(ioc) == "ip" and is_private_ip(ioc_value(ioc))}
    if not ips:
        return []
    from core.own_assets import lookup, own_assets
    assets = own_assets(case_dir)
    ips = {i: v for i, v in ips.items() if not (lookup(assets, v, "ip") or {}).get("host")}
    if not ips:
        return []
    if entries is None:
        # The case's own trace: the live log only when it is this case's, the
        # document on disk for a report built outside the run.
        try:
            from core.execution_log import trace_entries
            entries = trace_entries(case_dir) or []
        except Exception:  # noqa: BLE001
            entries = []
    # Only a disposition rules an address out here, and only where a call
    # it cites showed or searched the address (_ruled_by); a finding naming
    # the address cites it and never clears it. The ruling is a leave (no
    # binding the evidence supports), not a value ruled no indicator, so the
    # disposition's text names it (listed=False).
    rulings = _disposition_rulings(entries)
    own, shows = (own_text_lines(entries) if rulings else {}), {}
    from core.baseline import _plan_images, _reason, host_of_profile, profiles
    from core.claim_graph import load_graph
    from core.evidence_links import case_host_for, host_for_image
    root = Path(case_dir)
    profiled = {host_of_profile(case_dir, p).casefold() for p in profiles(case_dir)}
    try:
        image_of = {host_for_image(i["rel"], root).casefold(): i["path"] for i in _plan_images(root.resolve())}
    except Exception:  # noqa: BLE001
        image_of = {}
    nodes = [n for n in (load_graph(case_dir).get("nodes") or {}).values() if isinstance(n, dict)
             and n.get("kind") == "claim" and str(n.get("status") or "new") in
             ("new", "supported", "confirmed", "needs_review", "reviewed", "conflict")]
    # A claim cites an address in its statement or in its typed indicator rows.
    cites = {str(n.get("id")): "\n".join([str(n.get("statement") or "")] + [
        str(r.get("value") or "") for r in n.get("indicators") or [] if isinstance(r, dict)]) for n in nodes}
    out = []
    for ioc, addr in ips.items():
        rx = re.compile(r"(?<![\d.])" + re.escape(addr) + r"(?![\d.])")
        cited = [nid for nid, text in cites.items() if rx.search(text)]
        ruled = _ruled_by(ioc, rulings, own, shows, listed=False)[0] if rulings else None
        # A ruled-out address a current claim still cites stays listed, with
        # the ruling: the claim and the disposition disagree about it.
        if ruled is not None and not cited:
            continue
        cands = []
        for n in _merged_names(pivots[ioc].get("names") or {}):
            label = case_host_for(case_dir, n["name"].split("\\")[-1].rstrip("$"))
            has = bool(label) and label.casefold() in profiled
            cands.append({"name": n["name"], "rows": n["rows"], "logging_host": n["logging_host"],
                          "case_host": label, "profile": has,
                          "reason": "" if has or not label else (_reason(root.resolve(), image_of.get(label.casefold(), ""))
                                                                 or "the baseline pass has not run on it")})
        row = {"address": addr, "candidates": cands, "cited_by": cited}
        if ruled is not None:
            row["ruled_by"] = {"call": ruled["entry"].get("call_id"), "reason": _clause_of(ruled["text"], addr)}
        out.append(row)
    return out


def _clause_of(text: str, value: str) -> str:
    """The sentence or clause of ``text`` that names ``value``, whitespace
    folded; the whole text when none does."""
    low = value.casefold()
    clause = next((c for c in re.split(r"(?<=[.;])\s+", text) if low in c.casefold()), text)
    return " ".join(clause.split())


def address_gap_lines(case_dir: str | os.PathLike, language: str = "en", entries: list | None = None) -> list[str]:
    """Evidence Gaps: one line naming every unbound private address of the
    pivot ledger (unbound_addresses) with the names its authentication rows
    give, each case host's baseline state, the logging host's own name
    marked; an address a disposition rules out that a current claim cites
    with that ruling's clause. Nothing when every address is bound or ruled
    on."""
    rows = unbound_addresses(case_dir, entries)
    if not rows:
        return []
    de = language == "de"

    def cand(c: dict[str, Any]) -> str:
        if c["logging_host"]:
            return f"{c['name']} [" + ("eigener Name des protokollierenden Hosts" if de else "the logging host's own name") + "]"
        if c["case_host"]:
            state = (("Baseline-Profil vorhanden" if de else "baseline profile taken") if c["profile"] else
                     (("kein Baseline-Profil: " if de else "no baseline profile: ") + c["reason"]))
            return f"{c['name']} [" + ("Fall-Host " if de else "case host ") + f"{c['case_host']}, {state}]"
        return c["name"]
    from core.investigation_exit import ruled_out_clause
    items = []
    for a in rows[:8]:
        if a.get("ruled_by"):
            r = a["ruled_by"]
            items.append(f"`{a['address']}` " + ("per Disposition (Aufruf " if de else "left by disposition call ")
                         + f"{r['call']}" + (") ausgeschlossen: " if de else ": ")
                         + ruled_out_clause(r["reason"], [a["address"]])
                         + (" (zitiert von " if de else " (cited by ") + ", ".join(a["cited_by"][:3]) + ")")
            continue
        names = ", ".join(cand(c) for c in a["candidates"][:4])
        items.append(f"`{a['address']}` (" + ((("ihre Anmeldezeilen nennen " if de else "its authentication rows name ")
                                                + names) if names else
                                               ("kein Name in ihren Anmeldezeilen" if de else "no name in its authentication rows")) + ")")
    more = (f"; {len(rows) - 8} " + ("weitere" if de else "more")) if len(rows) > 8 else ""
    head = (f"- Interne Adressen ohne zugeordneten Host ({len(rows)}): " if de
            else f"- Internal addresses bound to no host ({len(rows)}): ")
    return [head + "; ".join(items) + more + "."]


def address_host_lines(case_dir: str | os.PathLike, entries: list | None = None) -> list[str]:
    """The work order's standing lines: one per unbound address a current
    claim cites whose authentication rows name a case host that has no
    baseline profile, with the stored reason it has none. The line names
    the open binding and what ends it; how to settle it is the reader's.
    Every other unbound address stays on the count line and in Evidence
    Gaps; one a disposition rules out (ruled_by) is in Evidence Gaps only."""
    out = []
    for a in unbound_addresses(case_dir, entries):
        hosts = [c for c in a["candidates"] if c["case_host"] and not c["profile"] and not c["logging_host"]]
        if not a["cited_by"] or not hosts or a.get("ruled_by"):
            continue
        named = "; ".join(f"{c['name']} = case host {c['case_host']}, no baseline profile ({c['reason']})" for c in hosts[:3])
        out.append(f"[address host] {a['address']} (cited by {', '.join(a['cited_by'][:3])}) is bound to no host; "
                   f"its authentication rows name {named}. A binding, or a disposition that names the address "
                   "and cites a call whose rows show it, ends this line.")
    return out


def count_lines(case_dir: str | os.PathLike, counts: dict[str, dict], *, sources: list[str],
                new_tables: list[str] | None = None, names: dict[str, dict] | None = None) -> list[str]:
    """The [estate counts] block: one line per indicator with rows, fewest
    hosts first, its rows per host with first and last time; a path
    indicator's full and name-only numbers; the indicators with no row
    anywhere on one line. Hosts come from the table's own path. A pass
    over ``new_tables`` (the tables that appeared since the last) names
    the tables instead: one line per indicator, its new tables with rows,
    most rows first, the first three named and the rest counted (a parser
    that writes one table per log leaves dozens at once). An address
    carries its bound host with the binding's basis (core.own_assets.
    binding_text), or the names its authentication rows give (``names``,
    names_text)."""
    from core.forensic_citation import host_mentioned, known_case_hosts
    hosts = known_case_hosts(case_dir)
    assets: dict[str, Any] | None = None

    def address_tail(ioc: str) -> str:
        nonlocal assets
        if ioc_type(ioc) != "ip":
            return ""
        try:
            from core.own_assets import binding_text, lookup, own_assets
            if assets is None:
                assets = own_assets(case_dir)
            hit = lookup(assets, ioc_value(ioc), "ip")
            if hit and hit.get("host"):
                return f"; own address, bound to {binding_text(hit)}"
        except Exception:  # noqa: BLE001 - the count stands without it
            pass
        return names_text((names or {}).get(ioc) or {})

    # The host comes from the table's own path, so a merged
    # timeline holding several hosts is credited to the one its path names
    # (or to the path itself); a per-row host column would split it.
    def host_of(src: str) -> str:
        return next((h for h in hosts if host_mentioned(h, src)), "") or src

    def span(c: dict) -> str:
        f, la = str(c.get("first") or "")[:16], str(c.get("last") or "")[:16]
        return f" ({f} .. {la})" if f and la and f != la else (f" ({f})" if f else "")
    rows, zero = [], []
    for ioc, per in counts.items():
        kind, value = ioc_type(ioc), ioc_value(ioc)
        full = {s: c for s, c in per.items() if c.get("full")}
        name = {s: c for s, c in per.items() if c.get("name")}
        if not full and not name:
            zero.append(f"{kind} {value}")
            continue
        if new_tables:
            hit = sorted(((s, per[s]) for s in new_tables if per.get(s)),
                         key=lambda sc: -int(sc[1].get("full") or sc[1].get("name") or 0))
            if not hit:
                zero.append(f"{kind} {value}")
                continue
            if len(new_tables) == 1:
                s, c = hit[0]
                rows.append((1, f"- new table {s}: {value} {c.get('full') or c.get('name')} rows{span(c)}"
                             + address_tail(ioc)))
            else:
                shown, more = hit[:3], hit[3:]
                rows.append((1, f"- new tables: {value} " + "; ".join(
                    f"{c.get('full') or c.get('name')} rows {s}{span(c)}" for s, c in shown)
                    + (f"; and {len(more)} more tables, "
                       f"{sum(int(c.get('full') or c.get('name') or 0) for _s, c in more)} rows" if more else "")
                    + address_tail(ioc)))
            continue
        by_host: dict[str, list] = {}
        for s, c in full.items():
            by_host.setdefault(host_of(s), []).append(c)
        hosts_txt = ", ".join(f"{sum(int(c['full']) for c in cs)} rows {h}{span(cs[0])}"
                              for h, cs in sorted(by_host.items(), key=lambda kv: -sum(int(c['full']) for c in kv[1])))
        other = len(sources) - len(full)
        if kind in ("path", "reg"):
            nh = {host_of(s) for s in name}
            line = (f"- {kind} {value}: full path " + (hosts_txt or "0 rows")
                    + f"; name only {sum(int(c['name']) for c in name.values())} rows on {len(nh)} hosts")
        else:
            line = (f"- {kind} {value}: {hosts_txt}" + (f"; 0 rows on {other} other tables" if other > 0 else "")
                    + address_tail(ioc))
        rows.append((len(by_host) or 99, line))
    if not rows and not zero:
        return []
    out = ["[estate counts] rows that contain each indicator, per host (case-insensitive):"]
    out += [line for _n, line in sorted(rows, key=lambda r: r[0])]
    if zero:
        where = "anywhere" if not new_tables else (
            "in the new table" if len(new_tables) == 1 else f"in the {len(new_tables)} new tables")
        out.append(f"- 0 rows {where}: {len(zero)} indicators ({', '.join(zero[:6])}"
                   + (", ..." if len(zero) > 6 else "") + ")")
    out.append("Counts are not rows: read the rows with table_grep on the host's table.")
    return out


def open_pivots(case_dir: str | os.PathLike) -> list[dict[str, Any]]:
    """Indicators with evidence still un-searched, worst first; none under
    the estate count, which owes no search (ATLAS_ESTATE_COUNT)."""
    from core.deferred_intents import estate_count_on
    if estate_count_on():
        return []
    ledger = load_pivots(case_dir)
    out: list[dict[str, Any]] = []
    for ioc, entry in (ledger.get("pivots") or {}).items():
        # Insertion order is relevance order (refresh_pivots stores targets
        # as relevant_targets ranked them). Sorting alphabetically here threw
        # that away: on a host with a hundred-odd event-log channels the nudge's
        # display cap then showed Application.evtx and cut off Security.evtx
        # — the ranking was computed and then discarded one function later
        #
        pending = [t for t, s in (entry.get("targets") or {}).items()
                   if s == "pending"]
        if pending:
            out.append({
                "ioc": ioc,
                "origin": entry.get("origin", ""),
                "pending": pending,
            })
    out.sort(key=lambda p: (-len(p["pending"]), p["ioc"]))
    return out


_GAP_T = {
    "en": ("- Not searched for in every relevant source ({n} indicator(s)): {items}",
           " and {m} more", ("source", "sources"), ", named in the brief"),
    "de": ("- Nicht in jeder relevanten Quelle gesucht ({n} Indikator(en)): {items}",
           " und {m} weitere", ("Quelle", "Quellen"), ", in der Fallbeschreibung genannt"),
}


def gap_lines(case_dir: str | os.PathLike, language: str = "en", host: str = "") -> list[str]:
    """Evidence Gaps: the indicators the findings or the brief name that
    were not searched for in every relevant source the case holds, the most
    owed first (open_pivots), one the analyst named marked as such; a host's
    report counts that host's sources only. Nothing when none is open."""
    from core.deferred_intents import estate_count_on
    if estate_count_on():
        return _counted_never_shown(case_dir, language, host)
    try:
        pending = open_pivots(case_dir)
    except Exception:  # noqa: BLE001 - the report is written without it
        return []
    rows = []
    for p in pending:
        k = sum(1 for t in p["pending"] if not host or _source_is_about_host(t, host, case_dir))
        if k:
            # An indicator's value is evidence text: one line, no code fence.
            value = " ".join((ioc_value(p["ioc"]) or p["ioc"]).replace("`", "").split())
            rows.append((value, k, p.get("origin") == _ANALYST_ORIGIN))
    if not rows:
        return []
    line, more, (one, many), briefed = _GAP_T["de" if language == "de" else "en"]
    items = ", ".join(f"`{v}` ({k} {one if k == 1 else many}{briefed if named else ''})"
                      for v, k, named in rows[:6])
    return [line.format(n=len(rows), items=items)
            + (more.format(m=len(rows) - 6) if len(rows) > 6 else "")]


def _counted_never_shown(case_dir, language: str, host: str) -> list[str]:
    """Evidence Gaps under the estate count: indicators with rows counted on
    a source no call showed them on."""
    try:
        pivots = load_pivots(case_dir).get("pivots") or {}
    except Exception:  # noqa: BLE001
        return []
    from core.forensic_citation import host_mentioned, known_case_hosts
    hosts = known_case_hosts(case_dir)
    items = []
    for ioc, entry in pivots.items():
        shown = entry.get("shown") or {}
        for src, c in (entry.get("counts") or {}).items():
            n = int(c.get("full") or 0)
            if not n or src in shown or (host and not _source_is_about_host(src, host, case_dir)):
                continue
            where = next((h for h in hosts if host_mentioned(h, src)), src)
            items.append(f"`{ioc_value(ioc)}` ({n} rows on {where})")
    if not items:
        return []
    head = ("- Zeilen gezählt, nie gezeigt: " if language == "de" else "- Rows counted, never shown: ")
    return [head + ", ".join(items[:8]) + (f" (+{len(items) - 8})" if len(items) > 8 else "")]


def pivot_stats(case_dir: str | os.PathLike) -> dict[str, int]:
    ledger = load_pivots(case_dir)
    stats = {"pivots": 0, "pending": 0, "searched": 0, "blocked": 0}
    for entry in (ledger.get("pivots") or {}).values():
        stats["pivots"] += 1
        for status in (entry.get("targets") or {}).values():
            if status in stats:
                stats[status] += 1
    return stats


# A nudge's searches: one pattern per source naming every indicator owed
# there, printed whole or not at all, bounded by the size of the patterns
# and the settling acts printed with them (not by a count of indicators). A search that names several indicators
# credits each of them (observe_search), so one scan of a large table does
# the work of many.
_NUDGE_PATTERN_BUDGET = 4000
# The characters a Python regex reads as syntax. A dot, a dash or a space in
# an indicator stays as written: a dot matching any character only widens a
# sweep whose rows are read, and every escape is one the model may double.
_PATTERN_SYNTAX_RE = re.compile(r"([\\()\[\]{}+*?^$|])")


def pattern_term(ioc: str) -> str:
    """An indicator as one alternative of a search pattern: a path or a
    registry key by its last component, an account by its user name
    (``_search_terms``), which matches either separator; it is less precise
    (the same name in another folder or domain also hits), and the rows a
    hit returns show the folder to judge. A name too short to be a term is
    printed with its folder, the two joined by either separator
    (``temp[\\/]+ab``), as is a value that is its only term. Any other
    indicator as its full value."""
    terms = _search_terms(ioc)
    kind = ioc_type(ioc)
    value = terms[-1] if kind in _JOINED_KINDS and terms else ioc_value(ioc)
    if kind in _JOINED_KINDS and re.search(r"[\\/]", value.strip("\\/")):
        return "[\\\\/]+".join(_PATTERN_SYNTAX_RE.sub(r"\\\1", c) for c in re.split(r"[\\/]+", value) if c)
    return _PATTERN_SYNTAX_RE.sub(r"\\\1", value)


def narrowed_term(ioc: str) -> str:
    """The narrowed search for a path, a registry key or an account: its
    last folder (an account: its domain) and its name joined by either
    separator, each as written with its regex syntax escaped
    (``temp[\\/]+svchost.exe``, ``corp[\\/]+jdoe``); "" for any other
    indicator or one with no folder. Printed on the indicator's line, so a
    model copies it instead of composing it."""
    if ioc_type(ioc) not in _JOINED_KINDS:
        return ""
    comps = [c for c in re.split(r"[\\/]+", ioc_value(ioc)) if c]
    if len(comps) < 2:
        return ""
    return "[\\\\/]+".join(_PATTERN_SYNTAX_RE.sub(r"\\\1", c) for c in comps[-2:])


def _settling_act(layout: dict, target: str, ioc: str) -> tuple[str, str]:
    """The search that settles a path, key or account on this source, by
    what the source's rows have shown of how they write it
    (``_note_layout``), as ``(how, text)``: "split" when a table row held
    the name in a column of its own (the two-column table_query on that
    column, ``_split_probe``); "strings" when only strings lines held the
    name without its folder (an account: its domain), which keep the
    folder in bytes no line carries (a raw file table, a hive), so no
    strings search rules it out and the table the source is parsed into
    is searched; "joined" when its rows write it whole (the narrowed
    pattern, ``narrowed_term``); ("", "") before the source has shown its
    layout, for an indicator with no folder, a path at a drive's root
    (``_at_drive_root``: no search but its name's rules it out), or any
    other kind. Where the layout was seen in a table parsed from the
    source (``_note_layout``'s ``table``), the act names that table.
    Ceiling: the folder's column is not known, it is printed as a
    placeholder."""
    comps = [c for c in re.split(r"[\\/]+", ioc_value(ioc)) if c]
    parts = _parts(ioc) if ioc_type(ioc) in _JOINED_KINDS else None
    if not parts or len(comps) < 2 or _at_drive_root(ioc) or not isinstance(layout.get(target), dict):
        return "", ""
    rec = layout[target].get(ioc_type(ioc)) or {}
    side = "domain" if ioc_type(ioc) == "account" else "folder"
    name, folder = (_PATTERN_SYNTAX_RE.sub(r"\\\1", c) for c in (comps[-1], comps[-2]))
    where = f"search {rec['table']} with" if rec.get("table") else "search"
    if rec.get("split") and rec.get("split_cols"):
        col = rec["split_cols"][0]
        return "split", (f"its rows hold {comps[-1]} in the column {col}, apart from its {side}: "
                         f"{where} table.table_query where=[\"{col}~{name}\", \"<{side} column>~{folder}\"]")
    if ((rec.get("text") or {}).get(parts[1]) or {}).get("split"):
        return "strings", _strings_act([ioc])
    if _layout_rec(layout, target, ioc).get("joined"):
        word = {"reg": "key"}.get(ioc_type(ioc), ioc_type(ioc))
        return "joined", f"its rows write the {word} whole: {where} pattern {narrowed_term(ioc)}"
    return "", ""


def _strings_act(iocs: list[str]) -> str:
    """The one search that settles, on one source, the paths, keys and
    accounts its strings lines held without their folder (an account: its
    domain): the table it is parsed into, with one pattern naming them all,
    since one call credits every indicator it names."""
    names = ", ".join(dict.fromkeys([c for c in re.split(r"[\\/]+", ioc_value(i)) if c][-1] for i in iocs))
    side = " or ".join(sorted({"domain" if ioc_type(i) == "account" else "folder" for i in iocs}))
    return (f"its strings hold {names} without {'its' if len(iocs) == 1 else 'their'} {side}, so no strings "
            f"search can rule out {', '.join(ioc_value(i) for i in iocs)} there: search the table it is parsed "
            f"into (parse it first where none exists) with pattern "
            + "|".join(dict.fromkeys(pattern_term(i) for i in iocs)))


def _owed_notes(layout: dict, target: str, iocs: list[str]) -> list[str]:
    """observe_search's lines for the indicators one call left owed on one
    source: one per indicator with a two-column query or a narrowed
    pattern, one for all whose act is the parsed table (``_strings_act``)."""
    acts = {i: _settling_act(layout, target, i) for i in dict.fromkeys(iocs)}
    lines = [f"[ioc pivot] {ioc_type(i)} {ioc_value(i)} is still owed on {target}: {text}."
             for i, (how, text) in acts.items() if how in ("split", "joined")]
    raw = [i for i, (how, _t) in acts.items() if how == "strings"]
    if raw:
        lines.append(f"[ioc pivot] {', '.join(f'{ioc_type(i)} {ioc_value(i)}' for i in raw)} "
                     f"{'is' if len(raw) == 1 else 'are'} still owed on {target}: {_strings_act(raw)}.")
    return lines


def _source_acts(layout: dict, target: str, iocs: list[str]) -> tuple[str, list[str]]:
    """``(pattern, acts)`` of one source's line in the nudge: the pattern
    names each indicator owed there that a pattern settles (by its
    narrowed form where the source writes it whole), the acts the others:
    a two-column query each, one search per table parsed from the source
    for those its rows write whole, one parsed-table search for all whose
    strings lines held the name alone."""
    acts = {i: _settling_act(layout, target, i) for i in dict.fromkeys(iocs)}
    tables: dict[str, list[str]] = {}
    for i, (how, _t) in acts.items():
        table = ((layout.get(target) or {}).get(ioc_type(i)) or {}).get("table")
        if how == "joined" and table:
            tables.setdefault(table, []).append(i)
    in_table = {i for owed in tables.values() for i in owed}
    pattern = "|".join(dict.fromkeys(narrowed_term(i) if how == "joined" else pattern_term(i)
                                     for i, (how, _t) in acts.items()
                                     if how in ("", "joined") and i not in in_table))
    raw = [i for i, (how, _t) in acts.items() if how == "strings"]
    return pattern, list(dict.fromkeys(t for how, t in acts.values() if how == "split")) + [
        f"its rows write {', '.join(ioc_value(i) for i in owed)} whole: search {table} with pattern "
        + "|".join(dict.fromkeys(narrowed_term(i) for i in owed)) for table, owed in tables.items()] + (
        [_strings_act(raw)] if raw else [])


def format_pivot_nudge(pivots: Iterable[dict[str, Any]], *, limit: int = 6,
                       case_dir: str | os.PathLike | None = None) -> str:
    """The message the loop shows the model: the searches still owed, one per
    source, each with a pattern naming every indicator owed there (``limit``
    sources at most, the ones owing the most first). What a hit means depends
    on who named the indicator: one a finding or the threat context named is
    corroborated by a hit; one the analyst named is judged against the
    analyst's statement, which may describe the estate's own infrastructure
    rather than a suspicion. With ``case_dir`` the statement is read from the
    brief as it stands now, so a fact added mid-run is quoted, not just
    keyed; only a nudge that shows an analyst-named indicator pays for that
    read. With ``case_dir`` a path, a key or an account whose source has
    shown how it writes it is asked for by the search that settles it there
    (``_source_acts``): the narrowed form in the pattern where its rows
    write it whole, a two-column table_query or one parsed-table search
    for all such indicators in place of their pattern terms otherwise, so
    the name search that could not settle them is not asked for again; the
    budget counts each line's pattern and acts."""
    pivots = list(pivots)
    if not pivots:
        return ""
    by_source: dict[str, list[dict[str, Any]]] = {}
    for p in pivots:
        for target in p.get("pending") or []:
            by_source.setdefault(target, []).append(p)
    # Most owed first; equal counts keep the order the pivots ranked them in.
    order = sorted(by_source, key=lambda t: -len(by_source[t]))
    layout = load_pivots(case_dir).get("layout") if case_dir is not None else {}
    layout = layout if isinstance(layout, dict) else {}
    shown: list[tuple[str, list[str]]] = []
    used = 0
    for target in order:
        if len(shown) >= limit:
            break
        pattern, acts = _source_acts(layout, target, [p["ioc"] for p in by_source[target]])
        acts = ([f"pattern {pattern}"] if pattern else []) + acts
        # The budget counts what the line asks for: its pattern and its acts.
        size = len(pattern) + sum(len(a) for a in acts[1 if pattern else 0:])
        if shown and used + size > _NUDGE_PATTERN_BUDGET:
            continue
        shown.append((target, acts))
        used += size
    in_shown = {p["ioc"] for target, _ in shown for p in by_source[target]}
    items = [p for p in pivots if p["ioc"] in in_shown]
    named_by_analyst = [p for p in items if p.get("origin") == _ANALYST_ORIGIN]
    statements: dict[str, dict[str, str]] = {}
    if named_by_analyst and case_dir is not None:
        try:
            from core.case_knowledge import indicator_statements
            statements = indicator_statements(case_dir)
        except Exception:  # noqa: BLE001 — a brief problem must not stop the nudge
            statements = {}
    lines = [
        "[ioc pivot] These indicators are not yet searched for across the "
        "evidence. Search each source below once, with the pattern given for "
        "it: it names every indicator owed there, joined with |, and one call "
        "credits every indicator it names in that source. The pattern is a "
        "Python regex: table.grep takes it as its pattern, strings.grep takes "
        "it or the list of its terms; an .evtx is parsed first (ez.evtxecmd, or "
        "misc.evtx_dump with an output_path) and its output searched. Copy it "
        "unchanged: a path, a registry key or an account is searched by its last "
        "component as printed, every other indicator written out in full (a "
        "shortened form credits nothing; the one allowed change is the narrowed "
        "form below). A path, a key or an account is credited only when a shown "
        "row holds its last folder (an account: its domain) and its name, in one "
        "cell or in two. When its name matched more rows than were shown and no "
        "shown row holds both, search the narrowed form printed on its indicator "
        "line: where one cell holds the whole path, as the pattern; where the rows "
        "hold the name and the folder in columns of their own, its two sides as "
        "table.table_query where=[\"<name column>~<name>\", \"<folder "
        "column>~<folder>\"]; a raw file (a file table, a hive) is parsed first "
        "and its table searched. "
        + _capped_result_hint()
        + (" For an indicator a finding or the threat context named, a "
           "corroborating hit is a finding (misc.record_finding)."
           if len(named_by_analyst) < len(items) else "")
        + (" For an indicator the analyst named"
           + (" (their statement is quoted below it where it stands in "
              "CASE.md)" if statements else " in CASE.md")
           + ", what a hit means depends on "
           "the statement. If it is a suspicion or an indicator seen "
           "elsewhere, a hit in this evidence is a finding: record it now "
           "with misc.record_finding (SUSPECTED or LIKELY while a binding is "
           "still open), citing the call. If it describes the environment (a "
           "known host or account), a hit that shows it doing its stated job "
           "is a disposition naming the statement, with the value in rules_out "
           "and its side (victim for the owner's own, third_party for another "
           "party's); anything else it does is "
           "judged like any other hit, and a suspicious one is a finding now."
           if named_by_analyst else "")
        + " A clean miss is a disposition, not a "
        "finding: record it with misc.record_agent_message(content=..., "
        "disposition=True), naming the indicators and the sources searched. "
        "A finding that only documents a search is a false conclusion, and "
        "the indicators it names re-open this queue. If a source genuinely "
        "cannot be examined (corrupt, empty, unparseable), record the "
        "failed attempt with coverage.mark_blocked(path, reason); a source "
        "blocked there is no longer owed here.",
        "Indicators:",
    ]
    for p in items:
        kind, value = ioc_type(p["ioc"]), ioc_value(p["ioc"])
        narrowed = narrowed_term(p["ioc"])
        narrowed = f"; narrowed: {narrowed}" if narrowed else ""
        if p.get("origin") == _ANALYST_ORIGIN:
            fact = statements.get(p["ioc"]) or {}
            lines.append(f"- {kind} {value}, named by the analyst in CASE.md{narrowed}")
            if fact.get("text"):
                said = " ".join(str(fact["text"]).split())
                said = said if len(said) <= 200 else said[:199].rstrip() + "…"
                lines.append(f"    statement{' ' + fact['id'] if fact.get('id') else ''}: "
                             f"\"{said}\"")
        else:
            lines.append(f"- {kind} {value}"
                         + (f" (from {p['origin']})" if p.get("origin") else "") + narrowed)
    lines.append("Searches owed, one per source:")
    for target, acts in shown:
        lines.append(f"- {target} ({len(by_source[target])} owed): " + "; ".join(acts))
    rest = [t for t in by_source if t not in {target for target, _ in shown}]
    if rest:
        pairs = sum(len(by_source[t]) for t in rest)
        lines.append(f"({len(rest)} more source{'s' if len(rest) != 1 else ''}, {pairs} more "
                     f"indicator search{'es' if pairs != 1 else ''}: in a later reminder)")
    return "\n".join(lines)

"""The case's own assets: hosts, addresses, directory names, accounts and
device serials that belong to the examined system or the organisation
whose systems were attacked.

An indicator list that names the owner's own domain controller as hostile
infrastructure sends a responder to block their own server. Every value in
this set is an affected asset (incident frame) or a subject identifier
(subject frame), never a block or hunt item. Sources, each recorded on the
entry:

* the evidence links of the brief (labels, aliases, principal rows);
* the hosts of the current claims;
* brief tables under an evidence or system section, where a cue word (IP,
  serial, domain) binds a value to the host in the row's first cell (a cue
  the clause marks as the other side's binds nothing); a table under any
  other heading may list the other side and is not read; comments, fenced
  examples and ``<placeholder>`` rows are no table;
* the brief's Environment table (``environment_rows``): network ranges and
  domains the system owner states before any evidence is read. A range
  covers every address inside it (``lookup``, type ``net``), a dotted domain
  every name under it (type ``domain_member``); organisation and site rows
  are context for the model and bind nothing;
* closed appositions in the claims ("HOST (IP)", "IP (HOST)", "HOST at
  IP"), the one prose form that states identity rather than a relation;
  nothing binds across a clause boundary, on a bare comma, or when the
  clause marks the value as the other side's;
* special-use and private directory names (.local, .lan, .internal ...),
  which name the owner's own directory;
* the system baseline profile under analysis/baseline, when present, bound
  to the case's label for its image, its computer name an alias of it.

An address keeps every binding a source states (``bindings``), each
baseline one with its basis (static or a DHCP lease); ``binding_text``
prints them.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

_IPV4 = r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE = re.compile(r"(?<![\d.])" + _IPV4 + r"(?![\d.])")
_DOTTED = r"[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+"
_SERIAL = r"[A-Za-z0-9][A-Za-z0-9_-]{7,}"
_OTHER_SIDE_RE = re.compile(
    r"(?i)\b(?:external|extern[ae]?|attacker(?:'s)?|angreifer\w*|c2|c&c|"
    r"command[- ]and[- ]control|remote|malicious|adversary|actor)\b")
_CLAUSE_END_RE = re.compile(r"[.!?](?=\s|$)|[;:](?=\s)|\n")
_DOMAIN_CUE_RE = re.compile(
    r"(?i)\b(?:domain|dom[aä]ne|realm|joined to(?: the domain)?)\W{1,3}(" + _DOTTED + r")")
_ESTATE_SECTIONS = frozenset({
    "evidence links", "evidence map", "evidence", "evidence files", "evidence sources",
    "hosts and evidence", "hosts & evidence", "evidence inventory", "target systems",
    "systems", "hosts", "systems in scope", "affected systems", "system inventory",
    "beweismittel", "systeme", "zielsysteme",
})
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_IP_CUE_RE = re.compile(r"(?i)\b(?:ip(?:v4)?(?: address)?|address|adresse)\b\W{0,4}(" + _IPV4 + r")")
_SERIAL_CUE_RE = re.compile(r"(?i)\b(?:serial(?: number| no\.?)?|s/n|seriennummer)\b\W{0,4}(" + _SERIAL + r")")
_TABLE_DOMAIN_RE = re.compile(r"(?i)\b(?:domain|dom[aä]ne)\b\W{0,4}(" + _DOTTED + r")")
_IP_HEADER_RE = re.compile(r"(?i)\b(?:ip|ipv4|address|adresse)\b")
_SERIAL_HEADER_RE = re.compile(r"(?i)\b(?:serial|s/n|seriennummer)\b")
# A "Domain" column of a hosts table names the owner's domain the same way an
# "IP" column names its addresses.
_DOMAIN_HEADER_RE = re.compile(r"(?i)\b(?:domain|dom(?:ä|ae)ne|dns)\b")
_DOMAIN_CELL_RE = re.compile(r"(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b")
_CURRENT = frozenset({"new", "supported", "confirmed", "needs_review", "reviewed", "conflict"})
_KINDS = ("ip", "host", "domain", "account", "serial")
# The Environment table: its headings and its Kind words, English and
# German spellings (lexical, no case data). "owner" and "organization" read
# as "organisation".
ENVIRONMENT_HEADINGS = frozenset({"environment", "umgebung"})
ENVIRONMENT_KINDS = ("organisation", "range", "site", "domain")
_ENV_KIND_WORDS = {"organisation": "organisation", "organization": "organisation", "owner": "organisation",
                   "range": "range", "network range": "range", "site": "site", "standort": "site",
                   "domain": "domain", "domäne": "domain", "domaene": "domain"}
# The broadest range a row may state. An IPv4 /8 is the largest block one
# organisation holds (10.0.0.0/8, the largest private block, is one); an
# IPv6 /32 is the usual smallest block a registry allocates to a provider or
# a large organisation. A broader row is a typo ("/2" for "/24") that would
# make a share of the internet the owner's, never blocked.
_RANGE_FLOOR = {4: 8, 6: 32}
_NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))*")
# The sources that are an earlier finding's own words: its host field and
# the names its statement holds. A reader that must not let findings
# decide what a name is leaves these out.
FINDING_SOURCES = frozenset({"claim_hosts", "directory_name", "claim_apposition"})


def normalize(value: str, kind: str) -> str:
    v = str(value or "").strip().strip("`*'\"")
    if kind == "serial":
        return v.upper()
    return v if kind == "ip" else v.rstrip(".").casefold()


def _clause_bounds(text: str, pos: int) -> tuple[int, int]:
    lo = max([m.end() for m in _CLAUSE_END_RE.finditer(text, 0, pos)] or [0])
    nxt = _CLAUSE_END_RE.search(text, pos)
    return lo, (nxt.start() if nxt else len(text))


def _other_side(text: str, pos: int) -> bool:
    lo, _ = _clause_bounds(text, pos)
    return bool(_OTHER_SIDE_RE.search(" ".join(text[lo:pos].split()[-3:])))


def _forms(name: str, alone: bool = False) -> list[re.Pattern[str]]:
    """The apposition shapes for one host name. ``alone``: the name may not
    sit inside a longer dashed name ("ws01" is not "OTHER-WS01")."""
    h = (r"(?<![\w-])" + re.escape(name) + r"(?![\w-])") if alone else r"\b" + re.escape(name) + r"\b"
    ip = r"(?P<ip>" + _IPV4 + r")"
    return [re.compile(p, re.I) for p in (
        rf"{h}\s*\(\s*(?:(?:ip|ipv4|address|adresse)\s*:?\s*)?{ip}\s*\)",
        rf"{ip}\s*\(\s*(?:(?:host|hostname|rechner)\s*:?\s*)?{h}\s*\)",
        rf"{h}\s+(?:at|has\s+(?:the\s+)?(?:ip\s+)?address|hat\s+die\s+(?:ip-?)?adresse)\s+{ip}\b",
        rf"\b(?:ip|ip address|address|adresse)\s+(?:of|von)\s+{h}\s+(?:is|ist)\s+{ip}\b",
        rf"{h}['’]s\s+(?:ip|ip address|address)\s+(?:is\s+)?{ip}\b")]


def _short_names(hosts: list[str]) -> dict[str, str]:
    """The names a labelled machine calls itself (forensic_citation.
    host_name_forms) that may bind for it: a form carrying a digit
    ("ws01" of CASE-WS01), never a bare word ("mail" of CORP-MAIL names
    any mail server), and never one two labels share or one that is
    another label whole (forensic_citation.host_form_owners, the one map
    of which host a written name names; the whole label binds by itself
    in bind_appositions)."""
    from core.forensic_citation import host_form_owners
    return {form: host for form, host in host_form_owners(tuple(str(h) for h in hosts)).items()
            if any(c.isdigit() for c in form) and form != host.lower()}


def bind_appositions(statement: str, hosts: Iterable[str]) -> list[tuple[str, str]]:
    """``(host, address)`` pairs the statement states as identities. A host
    is written by its label or by a short name it calls itself."""
    text, out = str(statement or ""), set()
    hosts = [h for h in hosts if h]
    names = [(h, h, False) for h in hosts] + [(f, h, True) for f, h in _short_names(hosts).items()]
    for name, host, alone in names:
        for rx in _forms(name, alone):
            for m in rx.finditer(text):
                if not _CLAUSE_END_RE.search(m.group(0)) and not _other_side(text, m.start("ip")):
                    out.add((host, m.group("ip")))
    return sorted(out)


# The sources whose own statement of a name makes it a label of the case's
# evidence (an Evidence Links entry, a profile's machine).
_LABEL_SOURCES = ("evidence_links", "baseline")
# How a binding's source is named in the lines a model reads.
_SOURCE_WORDS = {"brief_table": "the case brief", "baseline": "the system baseline",
                 "claim_apposition": "a recorded claim",
                 "brief_environment": "the case brief's Environment table"}
# The one source a range or a domain covers addresses and names below it
# for: a row the system owner typed as a range or a domain. A domain a
# free-text cell, a baseline or a claim names covers only itself.
_COVER_SOURCE = "brief_environment"


def _add(assets, kind, value, *, host="", source, claim_id="", basis=""):
    """One source's statement of an own value. An address keeps every
    (host, source[, basis]) statement in ``bindings``. A host name stated
    for another name (a machine's computer or host name for its label, an
    Evidence Links alias for its target) keeps that name in ``alias_of``;
    one a labelling source states for itself is a ``label``. _settle binds
    both once every source is read."""
    key = normalize(value, kind)
    if not key or len(key) > 128:
        return
    e = assets["values"].setdefault(f"{kind}:{key}", {
        "type": kind, "value": str(value).strip().strip("`*'\""), "host": host,
        "sources": [], "claim_ids": []})
    if source not in e["sources"]:
        e["sources"].append(source)
    if claim_id and claim_id not in e["claim_ids"]:
        e["claim_ids"].append(claim_id)
    if kind == "ip" and host:
        b = e.setdefault("bindings", [])
        if not any(x["host"].casefold() == host.casefold() and x["source"] == source for x in b):
            b.append({"host": host, "source": source, **({"basis": basis} if basis else {})})
        return
    if kind == "host" and host and normalize(host, "host") != key:
        of = e.setdefault("alias_of", [])
        if host.casefold() not in {x.casefold() for x in of}:
            of.append(host)
    elif kind == "host" and host and source in _LABEL_SOURCES:
        e["label"] = True
    e["host"] = e["host"] or host


def _settle(assets):
    """Bind once every source is read, so the order the sources are read in
    decides nothing about a name. A host name that exactly one other name
    claims (``alias_of``) stands for that name, followed to its end; a name
    that is a label of its own, or that two labels claim (two machines of
    one computer name), stands for itself. Every entry's host, and every
    binding of an address, is mapped through that, so a statement naming a
    machine by its computer name is a statement about its label. An address
    is then bound by its first source in the order the sources are read
    (brief, baseline, appositions), to no host when that source states two
    hosts for it (two installations holding one address); the other hosts
    stay on the entry (``bindings``) for the readers that name them."""
    values = assets["values"]

    def label(name: str) -> str:
        seen: set[str] = set()
        while True:
            key = normalize(name, "host")
            e = values.get(f"host:{key}") or {}
            of = e.get("alias_of") or []
            if key in seen or len(of) != 1 or e.get("label"):
                return name
            seen.add(key)
            name = of[0]
    for e in values.values():
        if e["type"] == "host":
            e["host"] = label(e["value"])
        elif e.get("host"):
            e["host"] = label(e["host"])
        if not e.get("bindings"):
            continue
        b: list[dict[str, Any]] = []
        for x in e["bindings"]:
            x = {**x, "host": label(x["host"])}
            if not any(y["host"].casefold() == x["host"].casefold() and y["source"] == x["source"] for y in b):
                b.append(x)
        e["bindings"] = b
        first = [x for x in b if x["source"] == b[0]["source"]]
        one = len({x["host"].casefold() for x in first}) == 1
        e["host"] = first[0]["host"] if one else ""
        e.pop("basis", None)
        if one and first[0].get("basis"):
            e["basis"] = first[0]["basis"]


def binding_text(entry: dict[str, Any] | None) -> str:
    """How an own address is bound, for the lines that print it: "CORP-WS01
    (static)", "CORP-WS01 (DHCP lease ... to ...)", or, when its first
    source states several hosts, "no single host (stated for A (...), B
    (...))"; a host another source states is named after it. A statement
    that does not bind carries its basis and its source in plain words
    ("CORP-WS02 (a recorded claim)"). A range or domain hit names the row
    that covers the value ("network range 10.0.0.0/24 (the case brief's
    Environment table)", "a name under ..."), an address bound to no host
    its value and source."""
    def words(e: dict[str, Any]) -> str:
        src = (e.get("sources") or [""])[0]
        return _SOURCE_WORDS.get(src, src)
    if entry and entry.get("type") == "net":
        return f"network range {entry['value']} ({words(entry)})"
    if entry and entry.get("type") == "domain_member":
        return f"a name under {entry['domain']} ({words(entry)})"
    if not entry or entry.get("type") != "ip":
        return ""
    b = entry.get("bindings") or []
    if not b and not entry.get("host"):
        return f"{entry['value']} ({words(entry)})" if entry.get("sources") else ""

    def one(x: dict[str, Any]) -> str:
        return x["host"] + " (" + ", ".join(w for w in (x.get("basis"), _SOURCE_WORDS.get(x["source"], x["source"])) if w) + ")"
    if not entry.get("host"):
        first = [x for x in b if b and x["source"] == b[0]["source"]]
        return "no single host (stated for " + ", ".join(one(x) for x in first) + ")" if first else ""
    text = entry["host"] + (f" ({entry['basis']})" if entry.get("basis") else "")
    other = [x for x in b if x["host"].casefold() != entry["host"].casefold()]
    return text + ("; also stated for " + ", ".join(one(x) for x in other) if other else "")

def bound_hosts(entry: dict[str, Any] | None) -> list[str]:
    """Every host a binding of the address names (the bound one first)."""
    out: list[str] = []
    for h in ([entry.get("host")] if entry and entry.get("host") else []) + [
            x["host"] for x in (entry or {}).get("bindings") or []]:
        if h and h.casefold() not in {o.casefold() for o in out}:
            out.append(h)
    return out


def _from_links(case_dir, assets):
    try:
        from core.evidence_links import load_evidence_links
        entries = load_evidence_links(case_dir).get("entries") or []
    except Exception:  # noqa: BLE001
        return
    for e in entries:
        if not isinstance(e, dict) or not str(e.get("label") or "").strip():
            continue
        label, kind = str(e["label"]).strip(), str(e.get("kind") or "")
        if kind == "principal":
            _add(assets, "account", label, source="evidence_links")
        elif kind in ("disk", "memory", "live", "evtx", "pcap", "alias"):
            dest = str(e.get("alias_of") or "").strip()
            if re.search(r"[A-Za-z]", label) and len(label) <= 64:
                _add(assets, "host", label, host=dest or label, source="evidence_links")
            if dest:
                _add(assets, "host", dest, host=dest, source="evidence_links")


def _nodes(case_dir):
    try:
        from core.claim_graph import load_graph
        nodes = (load_graph(case_dir).get("nodes") or {}).values()
    except Exception:  # noqa: BLE001
        return []
    return [n for n in nodes if isinstance(n, dict) and n.get("kind") in
            ("claim", "conclusion", "observation") and str(n.get("status") or "new") in _CURRENT]


def _heading(line: str) -> str | None:
    m = _HEADING_RE.match(line)
    if not m:
        return None
    title = re.sub(r"\s*\([^)]*\)\s*$", "", m.group(1).strip().strip("*_ ")).rstrip(":").strip()
    return title.casefold()


def _cell_key(value: Any) -> str:
    return str(value or "").strip().strip("`*_ ").strip().casefold()


def _range_value(value: str) -> tuple[str, str]:
    """``(canonical, reason)`` of a range row: a CIDR as ipaddress writes
    it, a bare address as itself; ``reason`` names a refusal."""
    import ipaddress
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return value, "not an address range (a CIDR, or one address)"
    floor = _RANGE_FLOOR[net.version]
    if net.prefixlen < floor:
        return str(net), f"broader than /{floor}"
    from core.indicators import _INTERNAL_NETS
    for block in _INTERNAL_NETS:
        # A range across a private block's edge is half private, half
        # public: a typo or a summary that names other parties' addresses.
        if block.version == net.version and net.overlaps(block) and not net.subnet_of(block):
            return str(net), f"overlaps the private block {block} without lying inside it"
    return (str(net.network_address) if "/" not in value else str(net)), ""


def environment_value(kind: Any, value: Any) -> tuple[str, str, str]:
    """``(kind, value, reason)`` of one Environment row: the kind word
    normalised ("" when unknown), the value as it is written back (a range
    as its canonical CIDR, a domain in lower case) and why the row binds
    nothing ("" for a row that binds, or is context: organisation, site)."""
    k = _ENV_KIND_WORDS.get(" ".join(_cell_key(kind).split()), "")
    v = str(value or "").strip().strip("`*_ ").strip()
    if not k:
        return "", v, f"unknown kind {str(kind or '').strip()!r} (one of {', '.join(ENVIRONMENT_KINDS)})"
    if not v:
        return k, v, "no value"
    if "|" in v or "\n" in v or "\r" in v:
        return k, v, "a value is one line without '|'"
    if k == "range":
        return (k, *_range_value(v))
    if k == "domain":
        d = v.rstrip(".").casefold()
        if len(d) > 253 or not _NAME_RE.fullmatch(d) or re.fullmatch(r"[\d.]+", d):
            return k, v, "not a domain name"
        return k, d, ""
    return k, v, ""


def environment_rows(markdown: str) -> list[dict[str, str]]:
    """The rows of the brief's Environment table, in order: ``kind``,
    ``value`` and ``reason`` as environment_value gives them, ``notes``,
    and ``written`` (the Kind and Value cells as typed). Comments and
    fenced examples are no table; a header, a separator and a row whose
    Kind or Value holds a ``<placeholder>`` are no row. The one parser of
    the table: the own-asset set, the autofill and the pages read it."""
    from core.evidence_links import _PLACEHOLDER_RE
    from core.investigation_tasks import _strip_noncontent_markdown
    def separator(s: str) -> bool:
        return s.startswith("|") and all(re.fullmatch(r":?-{3,}:?", c.strip()) for c in s.strip("|").split("|")
                                          if c.strip())

    out: list[dict[str, str]] = []
    inside = False
    lines = _strip_noncontent_markdown(markdown or "").splitlines()
    for i, line in enumerate(lines):
        title = _heading(line)
        if title is not None:
            inside = title in ENVIRONMENT_HEADINGS
            continue
        s = line.strip()
        # A header is the line a separator follows: a table typed without
        # one keeps its first line as a row (listed with its reason when it
        # binds nothing), never dropped unseen.
        if not inside or not s.startswith("|") or separator(s) or (
                i + 1 < len(lines) and separator(lines[i + 1].strip())):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")] + ["", ""]
        if not (cells[0] or cells[1]) or _PLACEHOLDER_RE.search(cells[0] + " " + cells[1]):
            continue
        kind, value, reason = environment_value(cells[0], cells[1])
        out.append({"kind": kind, "value": value, "reason": reason,
                    "notes": " ".join(c for c in cells[2:] if c), "written": f"{cells[0]} | {cells[1]}"})
    return out


def environment_spans(lines: list[str]) -> list[tuple[int, int]]:
    """``(heading_idx, end_idx)`` of each Environment section in ``lines``
    by environment_rows' own heading test (a trailing ':' or '(...)' names
    the same section); a heading inside a fence or an HTML comment is
    none, and a section ends at the next heading of any level."""
    from core.case_knowledge import comment_line_indexes
    from core.investigation_tasks import fenced_flags
    commented = comment_line_indexes(lines)
    fenced = fenced_flags(["" if i in commented else line for i, line in enumerate(lines)])
    out: list[tuple[int, int]] = []
    start: int | None = None
    for i, line in enumerate(lines):
        title = None if (fenced[i] or i in commented) else _heading(line)
        if title is None:
            continue
        if start is not None:
            out.append((start, i))
        start = i if title in ENVIRONMENT_HEADINGS else None
    if start is not None:
        out.append((start, len(lines)))
    return out


def _from_brief(case_dir, assets):
    try:
        from core.evidence_links import _PLACEHOLDER_RE, _SECTION_HEADINGS, parse_evidence_links
        from core.investigation_tasks import _strip_noncontent_markdown, read_case_markdown
        raw = read_case_markdown(case_dir) or ""
    except Exception:  # noqa: BLE001
        return
    for row in environment_rows(raw):
        if row["reason"] or row["kind"] not in ("range", "domain"):
            continue
        kind = "domain" if row["kind"] == "domain" else "net" if "/" in row["value"] else "ip"
        _add(assets, kind, row["value"], source=_COVER_SOURCE)
    # The links reader's own text: no comment, fenced example or
    # placeholder row is a table.
    text = _strip_noncontent_markdown(raw)
    # A principal row of the Evidence Links is an account (_from_links adds
    # it), never a host its noted address binds to.
    principals = {_cell_key(e.get("label")) for e in parse_evidence_links(text).get("entries") or []
                  if isinstance(e, dict) and e.get("kind") == "principal"}
    allowed, links, header = False, False, None
    for line in text.splitlines():
        title = _heading(line)
        if title is not None:
            allowed, links, header = title in _ESTATE_SECTIONS, title in _SECTION_HEADINGS, None
            continue
        s = line.strip()
        if not s.startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", c or "") for c in cells):
            continue
        if header is None:
            header = cells
            continue
        first = cells[0].strip("`*_ ").strip() if cells else ""
        if not allowed or not first or len(first) > 64 or _PLACEHOLDER_RE.search(first):
            continue
        if links and _cell_key(first) in principals:
            continue
        # A first cell that is an address names no host: the address is
        # own, bound to no host, and so is every value its row names.
        host = "" if _IPV4_RE.fullmatch(first) else first
        if host:
            _add(assets, "host", host, host=host, source="brief_table")
        else:
            _add(assets, "ip", first, source="brief_table")
        for i, cell in enumerate(cells[1:], start=1):
            col = header[i] if i < len(header) else ""
            # A cue word binds unless its clause marks the value as the
            # other side's ("beacons to the attacker C2 at IP ..."), the
            # rule the appositions follow; a column header binds always.
            for rx, kind in ((_IP_CUE_RE, "ip"), (_SERIAL_CUE_RE, "serial"), (_TABLE_DOMAIN_RE, "domain")):
                for m in rx.finditer(cell):
                    if not _other_side(cell, m.start()):
                        _add(assets, kind, m.group(1), host=host, source="brief_table")
            if _IP_HEADER_RE.search(col):
                for m in _IPV4_RE.finditer(cell):
                    _add(assets, "ip", m.group(0), host=host, source="brief_table")
            if _SERIAL_HEADER_RE.search(col):
                for m in re.finditer(r"\b" + _SERIAL + r"\b", cell):
                    _add(assets, "serial", m.group(0), host=host, source="brief_table")
            if _DOMAIN_HEADER_RE.search(col):
                for m in _DOMAIN_CELL_RE.finditer(cell):
                    if not re.fullmatch(r"[\d.]+", m.group(1)):
                        _add(assets, "domain", m.group(1), host=host, source="brief_table")


def _from_claims(nodes, assets):
    from core.ioc_catalog import _SPECIAL_USE_RE
    hosts = [e["value"] for e in assets["values"].values() if e["type"] == "host"]
    for n in nodes:
        text, nid, own = str(n.get("statement") or ""), str(n.get("id") or ""), str(n.get("host") or "")
        for host, ip in bind_appositions(text, hosts):
            _add(assets, "ip", ip, host=host, source="claim_apposition", claim_id=nid)
        for m in re.finditer(_DOTTED, text):
            if _SPECIAL_USE_RE.search(m.group(0)) and not _other_side(text, m.start()):
                _add(assets, "domain", m.group(0), host=own, source="directory_name", claim_id=nid)
        for m in _DOMAIN_CUE_RE.finditer(text):
            if _SPECIAL_USE_RE.search(m.group(1)) and not _other_side(text, m.start(1)):
                _add(assets, "domain", m.group(1), host=own, source="claim_apposition", claim_id=nid)


def _from_baseline(case_dir, assets):
    """The baseline profiles: the machine bound to the case's label for its
    image (core.baseline.host_of_profile, at read time), its computer name
    and host name entries of that label (source ``baseline_name``, so a
    machine is listed once by its label), each address per value with its
    basis (static or a DHCP lease, core.baseline.interface_addresses)."""
    folder = Path(case_dir) / "analysis" / "baseline"
    try:
        from core.baseline import host_of_profile, interface_addresses
    except Exception:  # noqa: BLE001
        return
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        ident = data.get("identity") or {}
        host = (host_of_profile(case_dir, data) if data.get("installation") else "") \
            or str(ident.get("computer_name") or data.get("host") or path.stem).strip()
        _add(assets, "host", host, host=host, source="baseline")
        for name in (ident.get("computer_name"), ident.get("hostname")):
            if name and normalize(str(name), "host") != normalize(host, "host"):
                _add(assets, "host", str(name), host=host, source="baseline_name")
        for key in ("domain", "primary_domain"):
            if ident.get(key):
                _add(assets, "domain", str(ident[key]), host=host, source="baseline")
        for iface in data.get("interfaces") or []:
            if not isinstance(iface, dict):
                continue
            for ip, basis in interface_addresses(iface):
                _add(assets, "ip", ip, host=host, source="baseline",
                     basis=basis + (", previous installation" if data.get("previous") else ""))
            # Profiles of another shape name the address by a plain key.
            for key in ("ip", "ipv4", "address"):
                for m in _IPV4_RE.finditer(str(iface.get(key) or "")):
                    if m.group(0) != "0.0.0.0":
                        _add(assets, "ip", m.group(0), host=host, source="baseline")
        for acct in data.get("accounts") or []:
            name = acct.get("name") if isinstance(acct, dict) else acct
            if name:
                _add(assets, "account", str(name), host=host, source="baseline")
        for dev in data.get("usb") or []:
            serial = dev.get("serial") if isinstance(dev, dict) else dev
            if serial:
                _add(assets, "serial", str(serial), host=host, source="baseline")


def own_assets(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Every own asset the sources yield, keyed ``type:normalised value``,
    plus the host list and, when the Environment table states any, the
    ranges (``nets``, narrowest first). Deterministic and side-effect free."""
    assets: dict[str, Any] = {"values": {}, "hosts": []}
    _from_links(case_dir, assets)
    nodes = _nodes(case_dir)
    for n in nodes:
        if str(n.get("host") or "").strip():
            _add(assets, "host", n["host"].strip(), host=n["host"].strip(), source="claim_hosts",
                 claim_id=str(n.get("id") or ""))
    _from_brief(case_dir, assets)
    _from_baseline(case_dir, assets)
    _from_claims(nodes, assets)
    _settle(assets)
    assets["hosts"] = sorted({e["value"] for e in assets["values"].values() if e["type"] == "host"},
                             key=str.casefold)
    import ipaddress
    nets = [e["value"] for e in assets["values"].values() if e["type"] == "net"]
    if nets:
        # Narrowest first: an address inside two rows is named by the
        # tighter one.
        assets["nets"] = sorted(nets, key=lambda n: -ipaddress.ip_network(n).prefixlen)
    return assets


def _in_range(assets: dict[str, Any], value: str) -> dict[str, Any] | None:
    """The narrowest Environment range holding the address, unless the
    address sits on a published shared edge (a CDN or cloud front serves
    every tenant: a range pasted as the owner's must not make the
    attacker's tenant on the same edge the owner's)."""
    nets = assets.get("nets") or []
    if not nets:
        return None
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    for n in nets:
        if ip in ipaddress.ip_network(n):
            from core.shared_infrastructure import mark
            return None if mark("ip", str(ip)) else assets["values"].get(f"net:{normalize(n, 'net')}")
    return None


def _under_domain(assets: dict[str, Any], value: str) -> dict[str, Any] | None:
    """A name under a dotted domain an Environment row states (label by
    label, the tightest first), unless the domain or the name is a
    published vendor service or popular name: a mail or cloud provider's
    domain typed as the owner's covers nobody else's names under it."""
    values = assets.get("values") or {}
    labels = normalize(value, "host").split(".")
    for i in range(1, len(labels) - 1):
        e = values.get("domain:" + ".".join(labels[i:]))
        if e and _COVER_SOURCE in e.get("sources", ()):
            from core.shared_infrastructure import mark
            name = ".".join(labels)
            if mark("domain", e["value"]) or mark("domain", name):
                return None
            return {"type": "domain_member", "value": name, "domain": e["value"], "host": "",
                    "sources": [_COVER_SOURCE], "claim_ids": []}
    return None


def lookup(assets: dict[str, Any], value: str, kind: str = "") -> dict[str, Any] | None:
    """The own-asset entry for ``value``, or None. A domain candidate also
    matches a host of the same name; an account matches by its bare name.
    With no exact entry, an address inside an Environment range answers
    with that range (type ``net``, no host) and a name under an Environment
    domain with ``{"type": "domain_member", "domain": ...}``."""
    values = assets.get("values") or {}
    for k in ([kind] if kind else _KINDS):
        hit = values.get(f"{k}:{normalize(value, k)}")
        if hit:
            return hit
    if kind in ("domain", "host", ""):
        for k in ("host", "domain"):
            hit = values.get(f"{k}:{normalize(value, 'host')}")
            if hit:
                return hit
    if kind in ("account", ""):
        bare = normalize(value, "account").split("\\")[-1].split("@")[0]
        hit = values.get(f"account:{bare}")
        if hit:
            return hit
    # No exact entry: an Environment range or domain that covers the value.
    if kind in ("ip", ""):
        hit = _in_range(assets, value)
        if hit:
            return hit
    if kind in ("domain", "host", ""):
        return _under_domain(assets, value)
    return None

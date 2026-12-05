"""Curated IOCs — what an analyst would hand to a threat-intel team.

The hard part of an IOC list is not extraction, it is refusal. A run that
watched ransomware touch a million files must not produce a million
indicators; it must produce one: ``*.locked``. So this module is built
around two rules, in order.

**1. Only recorded beliefs are candidates.** Never raw tool output. Atlas
records a belief only when ``record_finding`` passes its gates, so the
claim graph is already a curation boundary — the mass-encryption event
arrives as a single claim, not a million. Reading tool output directly
would reintroduce exactly the flood this exists to prevent.

**2. Being mentioned is not being implicated.** "Security.evtx shows a
logon for tempadmin on SRV01" mentions a file (the *evidence*), a host
(the *victim*) and an account. Only the account is a candidate indicator,
and only because of what the surrounding sentence says about it. Every
(indicator, belief) pair is therefore scored for a *role* from the language
around it, and anything that earns no role is dropped rather than listed
with a shrug.

Naming is deliberately split. Behaviour — "installed from a user's
Downloads directory, then executed" — is timeless and needs no
maintenance, so it is the primary signal. Tool *names* are the part that
goes stale, so the built-in list is a frozen bootstrap seed that is never
grown by hand; the living lexicon is the Brain, which learns adversary
tooling from finished runs (see ``adversary_tool_terms``). If the Brain is
empty or nobody reviews a candidate, behaviour-first still works and the
list degrades in quality rather than breaking.
"""
from __future__ import annotations

import functools
import os
import re
import datetime as _dt
from pathlib import Path
from dataclasses import dataclass, field
from collections.abc import Iterable, Sequence
from typing import Any, Optional

SCHEMA_VERSION = "1.0"

# Roles an indicator can earn. Anything that earns none is not an IOC.
ATTACKER_TOOL = "attacker_tool"
ATTACKER_FILE = "attacker_file"
ATTACKER_ACCOUNT = "attacker_account"
ATTACKER_INFRA = "attacker_infra"
ATTACKER_HOST = "attacker_host"
COMPROMISED_HOST = "compromised_host"
PATTERN = "pattern"
AFFECTED_ASSET = "affected_asset"
SUBJECT_IDENTIFIER = "subject_identifier"
THIRD_PARTY = "third_party"
UNDETERMINED = "undetermined"

_ROLE_ORDER = [ATTACKER_TOOL, ATTACKER_INFRA, ATTACKER_HOST, ATTACKER_ACCOUNT,
               ATTACKER_FILE, PATTERN, COMPROMISED_HOST, SUBJECT_IDENTIFIER,
               THIRD_PARTY, UNDETERMINED, AFFECTED_ASSET]

_CONFIDENCE_RANK = {"CONFIRMED": 4, "LIKELY": 3, "SUSPECTED": 2,
                    "UNCONFIRMED": 1}

# ── language signals ─────────────────────────────────────────────────────
#
# What the belief says *about* the indicator. These decide the role; the
# tool names below only ever adjust confidence.
_ATTACK_ACTION_RE = re.compile(
    # "dropped" only with a file-like object: a firewall drops connections
    # ("500 dropped connections", "was dropped by a deny rule"), and that verb
    # made the firewall's own address attacker infrastructure.
    r"(?i)\b(install(?:ed|s)?|drop(?:ped|s)?\s+(?:(?:a|an|the|its|their)\s+)?"
    r"(?:files?|binar(?:y|ies)|payloads?|tools?|executables?|scripts?|dlls?|"
    r"webshells?|malware|ransomware|beacons?|implants?|"
    r"\S+\.(?:exe|dll|ps1|bat|vbs|js|sys|jar|py|sh|msi|scr|cmd)\b)|"
    r"deploy(?:ed|s)?|execut(?:ed|es|ion)|"
    r"ran|run|launch(?:ed|es)?|creat(?:ed|es)?|add(?:ed|s)?|stag(?:ed|ing)|"
    r"exfiltrat(?:ed|es|ion)|encrypt(?:ed|s|ion)|upload(?:ed|s)?|"
    r"download(?:ed|s)?|beacon(?:ed|s|ing)?|connect(?:ed|s)?\s+to|"
    r"persist(?:ence|ed)?|lateral\s+movement|privilege\s+escalation|"
    r"disabl(?:ed|es)|clear(?:ed|s)|delet(?:ed|es)|renam(?:ed|es)|"
    # Naming an attacker is describing attacker activity — see _MALICE_RE.
    r"attacker|adversary|threat\s+actor|intrusion|compromis(?:e|ed))\b"
)
# Characterisation of the *artifact*: this thing is bad.
#
# "attacker", "intrusion" and "compromised" are not listed here: they would make
# every sentence in an intrusion report read as malicious characterisation
# of everything it named — "tools executed by the attacker: taskmgr.exe"
# then promoted taskmgr.exe on the strength of the word "attacker". Framing
# the incident is true of the whole report and so corroborates nothing;
# it now counts as action, leaving every (action or malice) test unchanged
# while the stricter executable rule gets the real signal it asks for.
_MALICE_RE = re.compile(
    r"(?i)\b(malicious|suspicious|unauthori[sz]ed|"
    r"ransomware|backdoor|c2|command[- ]and[- ]control|"
    r"credential\s+(?:dump|theft|harvest)|"
    r"(?:dump|steal|harvest)(?:s|ed|ing)?\s+(?:the\s+|of\s+)?(?:credentials?|passwords?|hashes|lsass)|"
    r"byovd|vulnerable\s+driver|"
    r"anti[- ]forensic|payload|dropper|"
    r"remote\s+access\s+(?:tool|client)|rmm)\b"
)
# "we looked and it is not there" — nothing in such a sentence is an IOC.
_NEGATIVE_RE = re.compile(
    # \w+ could not span a filename, so "No mimikatz.exe was found" read as a
    # sighting. The subject is any run of non-space tokens up to the verb.
    r"(?i)(\bno\s+\S+(?:\s+\S+){0,4}?\s+(?:were|was|is|are)\s+"
    r"(?:found|present|observed|identified|detected)"
    r"|\b(?:were|was|is|are)\s+not\s+"
    r"(?:found|present|observed|identified|detected)"
    r"|\bnot\s+present\b|\bno\s+evidence\s+of\b"
    r"|\bcontains?\s+only\b|\bshows?\s+no\b|\bexcludes?\b"
    r"|\bno\s+indication\b|\bdid\s+not\s+contain\b"
    r"|\b(?:are|is|were|was)\s+absent\b|\babsent\s+from\b"
    # "we looked and it is nothing" — a value the belief itself dismisses.
    r"|\bnot\s+(?:an?\s+)?(?:attacker|malicious|adversary|threat)\b)"
)
# A dismissal: the belief looked at the value and calls it nothing. One the
# sentence negates ("does not appear benign", "cannot rule out") is the
# analyst's suspicion in the analyst's own words and reads as malice. A
# missed negator here would lose an indicator silently, so the negator is
# read widely: contractions, "cannot", "unable to", three words of gap,
# stopping at a conjunction ("was not blocked and is benign" dismisses).
_DISMISSAL_RE = re.compile(r"(?i)\bbenign\b|\bfalse\s+positives?\b|\brules?\s+out\b")
_DISMISSAL_NEGATOR = re.compile(
    r"(?i)(?:\b(?:not|no|never|nor|without|cannot)|n['’]t|\bunable\s+to)\s+(?!only\b)"
    r"(?:(?:a|an|the|any)\s+)?(?:(?!(?:and|but|or)\b)[\w/-]+\s+){0,3}$")
# An attack word the sentence negates ("not network exfiltration channels",
# "no C2 traffic") describes no attack: the analyst's clearing of a value
# must not attribute it on the strength of the very word being denied. Read
# narrowly, a negator within two words that stops at "and" and "but" ("was
# not blocked and exfiltrated data to X" asserts the exfiltration; "did not
# alert or exfiltrate" denies both): a missed negator on an attack word
# only adds a pivot, a negator read too widely would hide one.
_NEGATED = re.compile(
    r"(?i)\b(?:not|no|never|nor|without)\s+(?!only\b|doubt\b)"
    r"(?:(?:a|an|the|any)\s+)?(?:(?!(?:and|but)\b)[\w/-]+\s+){0,2}$")


def _negated_before(text: str, pos: int, negator: re.Pattern = _NEGATED) -> bool:
    return negator.search(text[max(0, pos - 60):pos]) is not None


def _asserted(rx: re.Pattern, text: str) -> bool:
    """Whether ``rx`` matches ``text`` somewhere the sentence does not negate."""
    return any(not _negated_before(text, m.start()) for m in rx.finditer(text))


def _dismissal(text: str) -> tuple[bool, bool]:
    """``(dismissed, suspicion)``: a dismissal the sentence asserts, and one
    it negates. Either may hold; an asserted dismissal wins."""
    dismissed = suspicion = False
    for m in _DISMISSAL_RE.finditer(text):
        if _negated_before(text, m.start(), _DISMISSAL_NEGATOR):
            suspicion = True
        else:
            dismissed = True
    return dismissed, suspicion
# Locations that make a binary interesting regardless of its name — this is
# the signal that generalises to tooling nobody has named yet.
_SUSPICIOUS_LOCATION_RE = re.compile(
    r"(?i)(\\users\\[^\\\s]+\\(?:downloads|desktop|documents)|"
    r"\\temp(?:\\|\b)|\\tmp(?:\\|\b)|\\appdata\\local\\temp|\\programdata\\|"
    r"\\inetcache|\\public\\|/tmp/|/dev/shm/|\\perflogs)"
)

# Frozen bootstrap seed. Its only job is cold start on a fresh install.
# It is NOT an encyclopedia and must not be grown by hand — new adversary
# tooling reaches Atlas through the Brain (adversary_tool_terms), learned
# from finished runs. A name here never makes something an IOC on its own;
# it only raises confidence in something behaviour already flagged.
_SEED_TOOL_TERMS = frozenset({
    "mimikatz", "mimidrv", "psexec", "procdump", "rclone", "cobaltstrike",
    "lazagne", "bloodhound", "sharphound", "adfind", "rubeus",
    "impacket", "winpeas", "seatbelt", "ngrok", "anydesk", "screenconnect",
    "teamviewer", "megacmd", "advanced_ip_scanner", "netcat", "plink",
})

# Software that is ordinary in isolation and only matters when behaviour
# says so (staging, exfiltration). Never promoted on the name alone, and
# never worth remembering as adversary tooling: knowing that an attacker
# used 7-Zip once teaches the next investigation nothing.
_DUAL_USE_TERMS = frozenset({
    "7-zip", "7zip", "7z", "winrar", "rsync", "curl", "wget", "certutil",
    "bitsadmin", "powershell", "cmd.exe", "wmic", "at.exe", "schtasks",
    "net.exe", "netsh", "reg.exe", "vssadmin", "wevtutil", "ftp",
})

_EXECUTABLE_RE = re.compile(
    r"(?i)\.(exe|dll|sys|ps1|bat|cmd|vbs|js|scr|jar|py|sh|elf|msi)$")
_ACCOUNT_PATH_RE = re.compile(r"(?i)[\\/]users[\\/]([^\\/\s]{2,64})[\\/]")
_HOME_PATH_RE = re.compile(r"(?i)[\\/]home[\\/]([^\\/\s]{2,64})[\\/]")


def paired_quotes(bound: int) -> str:
    """A quoted value of 2 to `bound` characters, one capture group per
    quote form: "...", “...”, '...', ‘...’ and, for both single pairs, a
    one-word value before a possessive ('jdoe's, ‘jdoe’s). Each opener
    closes only on its own closer, so the value may hold the other quotes
    ('user "O'Neil"'). In a single-quote pair a quote with a letter on both
    sides is an apostrophe inside the name ('O'Neil', ‘O’Neil’) and the
    closer is a quote not followed by a letter, or a quote before a lone
    "s" when the value is one word. The value holds a letter or a digit: a
    blank or punctuation-only value is no name. A reader takes the one
    group that matched.
    Limits: a mixed pair ("jane.doe”) and other quote styles („...“, «...»)
    are not read; a quoted name of several words before a possessive
    ('Jane Doe's) is not read, because its closer cannot be told from an
    apostrophe later in the sentence."""
    n = "{2,%d}" % bound
    letter = r"[^\W\d_]"

    def single(o: str, c: str) -> str:
        apos = r"(?<=%s)%s(?=%s)" % (letter, c, letter)
        head = r"%s(?=[^%s\n]*[^\W_])" % (o, c)
        whole = r"%s((?:[^%s\n]|%s)%s)%s(?!%s)" % (head, c, apos, n, c, letter)
        word = r"%s((?:[^%s\s]|%s)%s)%s(?=s(?!%s))" % (head, c, apos, n, c, letter)
        return "|" + whole + "|" + word
    return (r'"(?=[^"\n]*[^\W_])([^"\n]%s)"|“(?=[^”\n]*[^\W_])([^”\n]%s)”' % (n, n)
            + single("'", "'") + single("‘", "’"))


# "the tempadmin account", "user Jane.Doe" — but only when the token
# actually looks like a principal. The looser form of this rule harvested
# "user data" -> data and "account or" -> or.
# Only the token *after* the keyword. The mirrored form ("<word> account")
# harvested the preceding adjective — "encrypted user data" -> encrypted.
# The capture spans a backslash so "user EXAMPLE\jane.doe" is read
# whole; stopping at the separator harvested the *domain* as the principal.
# A quoted value is taken whole up to its closing quote (paired_quotes): the
# writer's quotes are its boundary, so 'user "Jane Doe"' is one name.
_NAMED_USER_RE = re.compile(
    r"(?i)\b(?:account|user|username|principal)\s+"
    r"(?:" + paired_quotes(64) + r"|([A-Za-z][\w.$\\-]{2,63}))")


def named_user(m: re.Match) -> tuple[str, int]:
    """The name an _NAMED_USER_RE match holds and where it starts: the
    quoted value whole, else the bare token (exactly one group matched)."""
    return m.group(m.lastindex).strip(), m.start(m.lastindex)


# A principal is written like a name, not like ordinary prose. Quoted, or
# qualified (DOMAIN\user, first.last), or capitalised, or carrying a digit
# — anything else after "account"/"user" is the next English word, which is
# how "covert account creation" yielded `creation` and "Guest account via
# explorer.exe" yielded `via`. A bare lowercase token is accepted only when
# the statement writes it as a principal somewhere else (quoted, or
# qualified).
_PRINCIPAL_SHAPE_RE = re.compile(r"[A-Z0-9]|[.\\$_-]")


def written_as_principal(token: str, statement: str) -> bool:
    """True when `token` is written as a name rather than as ordinary prose.
    The one rule for every reader of principal names out of prose (this
    catalog, the DAIR candidate pivots, the report gate's account checks)."""
    if _PRINCIPAL_SHAPE_RE.search(token):
        return True
    esc = re.escape(token)
    return bool(re.search(r"(?i)['\"`‘’“”]%s['\"`‘’“”]|[\\/]%s\b" % (esc, esc), statement))

# Extensions that make a token genuinely a file. Without this check
# core.entities' filename shape (name.ext) claims "john.roe" and
# "example.com" as files. These are ordinary file types, not artifacts
# of any one incident — see ``_looks_like_file`` for encrypted names. One
# list, kept in core.entities.
from core.entities import FILE_EXTENSIONS as _KNOWN_FILE_EXT


def _looks_like_file(low: str) -> bool:
    """True when a ``name.ext`` token is really a filename.

    Ransomware renames keep the original extension and append their own:
    ``background.png.locked``, ``report.docx.WNCRY``. Judging by the
    extension *underneath* the appended one recognises every family without
    a list of family suffixes — such a list is stale by the next engagement
    and encodes one incident into the tool.
    """
    parts = low.split(".")
    if len(parts) < 2:
        return False
    if parts[-1] in _KNOWN_FILE_EXT:
        return True
    return len(parts) > 2 and parts[-2] in _KNOWN_FILE_EXT


@functools.lru_cache(maxsize=1)
def _tlds() -> frozenset[str]:
    """The delegated top-level domains from the vendored IANA list, plus
    the names the standards reserve beside it (the list's own trailing
    block); empty when the list is missing, which makes every dotted token
    a non-domain rather than every dotted token a domain."""
    path = Path(__file__).resolve().parents[1] / "share" / ".common" / "tlds.txt"
    try:
        entries = frozenset(
            line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#"))
    except OSError:
        entries = frozenset()
    if len(entries) < 1000:
        import sys
        print(f"atlas: the top-level domain list {path} is missing or short "
              f"({len(entries)} entries): domain and email indicators cannot be checked "
              "(restore share/.common/tlds.txt from the repository)", file=sys.stderr)
    return entries


def tld_list_missing() -> bool:
    return len(_tlds()) < 1000


# Usenet top-level hierarchies: a dotted token under one of them is a
# newsgroup when its last label is no top-level domain, or when a group cue
# governs the sentence and the hierarchy is not "news" (news.example.com is
# a news server). The cue words name groups, not servers.
_USENET_HIERARCHIES = frozenset({
    "alt", "comp", "rec", "sci", "soc", "talk", "news", "misc", "humanities",
    "free", "de", "uk", "fr", "it", "nl",
})
_NEWSGROUP_CUE_RE = re.compile(r"(?i)\b(?:newsgroups?|nachrichtengruppen?|group:)")
_SENTENCE_END_RE = re.compile(r"[.!?](?=\s|$)|\n")
# Special-use and private suffixes name the owner's own directory: an
# own-asset candidate, never attacker infrastructure, never an account.
_SPECIAL_USE_RE = re.compile(
    r"(?i)\.(?:local|localdomain|lan|internal|corp|home|home\.arpa|test|localhost)$")


def _url_host_ok(host: str) -> bool:
    """A URL's host is an address, or a name under a delegated or a
    special-use suffix; the file-name rules do not apply to it."""
    labels = host.split(".")
    return bool(host) and (_valid_ip(host) or _SPECIAL_USE_RE.search(host) is not None
                           or (len(labels) >= 2 and labels[-1] in _tlds()))


def _valid_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(value or "").strip("[]"))
        return True
    except ValueError:
        return False


def _cue_scopes(statement: str) -> list[tuple[int, int]]:
    """Spans a newsgroup cue governs: from the cue to the sentence end."""
    out = []
    for m in _NEWSGROUP_CUE_RE.finditer(statement):
        end = _SENTENCE_END_RE.search(statement, m.end())
        out.append((m.start(), end.start() if end else len(statement)))
    return out


def _dotted_kind(value: str, *, cued: bool = False) -> str:
    """What a dotted token is: ``file``, ``domain``, ``internal`` (a
    special-use name), ``newsgroup`` or ``""``. File-name rules run before
    the top-level-domain test because several extensions (md, py, zip, pf)
    are delegated domains too."""
    low = value.lower().strip(".")
    labels = low.split(".")
    if len(labels) < 2 or not labels[-1]:
        return ""
    if re.fullmatch(r"[\d.]+", low):
        return ""
    # A last label that is a file extension is a file, whatever the list
    # says about it. The extension underneath an appended one
    # ("report.docx.WNCRY") reads as a file only when the last label is no
    # delegated name: "node.js.org" is a host.
    if labels[-1] in _KNOWN_FILE_EXT:
        return "file"
    if len(labels) > 2 and labels[-2] in _KNOWN_FILE_EXT and labels[-1] not in _tlds():
        return "file"
    try:
        from core.artifact_value import artifact_score
        if artifact_score(value)[0] >= 55:
            return "file"
    except Exception:  # noqa: BLE001
        pass
    if _SPECIAL_USE_RE.search(low):
        return "internal"
    tld = labels[-1] in _tlds()
    hierarchy = labels[0] in _USENET_HIERARCHIES
    if (not tld and (cued or hierarchy)) or (tld and cued and hierarchy and labels[0] != "news"):
        return "newsgroup"
    return "domain" if tld else ""


def _host_of(value: str) -> str:
    """The host of a URL, an email address or a host:port form."""
    v = str(value or "").lower().strip()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/")[0].split("?")[0]
    v = v.rsplit("@", 1)[-1]
    if v.startswith("["):
        return v[1:].split("]")[0]
    return v.split(":")[0].rstrip(".")


def url_host(value: str) -> str:
    """The one short term that stands for a URL where its full text cannot
    (a listing path for the leave sweep, a search term for the pivot
    ledger): its host (_host_of: lowered, userinfo and port cut) when it is
    a dotted name, an IPv4 address or an IPv6 literal. "" for a single-label
    host ("localhost", an intranet name: a word any path or row can hold),
    for an address that names no peer (loopback, link-local, unspecified,
    multicast, broadcast and reserved space, IPv4 and IPv6: every host's own
    tables hold these, and the pivot ledger refuses them as addresses) and
    for a value that is no URL or names no host. A private address is a
    peer and stays a term. Never the file or folder its path ends in: a file
    of that name stands on any volume and in any table. A path or a row that
    holds the host followed by the URL's path tail holds the host, so the
    one term reads both. A backslash separates like a slash, as a browser
    reads it."""
    import ipaddress

    from core.indicators import _never_block
    text = str(value or "").replace("\\", "/").split("#", 1)[0]
    host = _host_of(text) if "://" in text else ""
    if "." not in host and ":" not in host:
        return ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return "" if ip.is_loopback or ip.is_link_local or _never_block(host) else host


def _carries(name: str, term: str) -> bool:
    """A file name carries a tool term between non-letters ("psexec" in
    "psexec64.exe"; "net" is not in "magnet.exe")."""
    return re.search(r"(?<![a-z])" + re.escape(term) + r"(?![a-z])", name) is not None


def _has_term(term: str, low: str) -> bool:
    """A lexicon term matches whole tokens only: ``mimikatz`` is in
    ``mimikatz.exe`` and not in ``beaconing``."""
    return re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", low) is not None
# Ordinary English that follows "user"/"account" and is never a principal.
_NOT_A_PRINCIPAL = frozenset({
    "data", "share", "shares", "files", "file", "activity", "profile",
    "profiles", "accounts", "account", "interaction", "interactions",
    "directory", "directories", "folder", "folders", "name", "names",
    "context", "artifacts", "artifact", "and", "or", "on", "in", "the",
    "was", "were", "is", "are", "logon", "logons", "session", "sessions",
    # identifiers and attributes that follow "account" in an event summary:
    # "Account SID: S-1-5-…" yielded a principal called SID
    "sid", "rid", "guid", "uid", "gid", "pid", "id", "type", "status",
    "lockout", "password", "policy", "domain", "creation", "created",
    "deleted", "enabled", "disabled", "expires", "management", "control",
    # path segments that look like DOMAIN\user but are not, such as
    # "microsoft/user" from ProgramData\Microsoft\User Account Pictures
    "user", "users", "public", "default", "microsoft", "windows",
    "programdata", "system", "network", "local", "service",
})
# Path segments that are directories, not machines — they reach the host
# category only because a doubled backslash makes them look like UNC.
_NOT_A_HOST = frozenset({
    "users", "all", "windows", "shares", "share", "programdata", "temp",
    "downloads", "desktop", "documents", "public", "system32", "appdata",
    "program files", "winevt", "logs", "config",
    # Windows' fixed pseudo-domain of its built-in groups (S-1-5-32):
    # universal OS naming, never a machine or an account's domain.
    "builtin",
})
# host:port as written in prose ("connects to relay.example.com:443").
_DOMAIN_RE = re.compile(
    r"(?i)(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,24})\b")
# Victim documents caught by ransomware are covered by the pattern IOC;
# listing them individually is the flood this module exists to prevent.
_VICTIM_DOC_RE = re.compile(
    r"(?i)\.(pdf|docx?|xlsx?|pptx?|odt|ods|jpe?g|png|gif|zip|rar|eml|msg)$")


def _normalize_statement(text: str) -> str:
    """Undo JSON-style escaping a model may leave in a statement.

    Doubled backslashes (``C:\\\\Users\\\\x``) hid a staging location from
    the role test; but collapsing them everywhere also turned a real UNC
    path (``\\\\srv01\\c$``) into a local one and lost the host. The
    rule core.entities.extract applies too (core.json_text.undoubled):
    collapse only when the text has no single backslash at all — then
    every pair is an escape.
    """
    from core.json_text import undoubled
    return undoubled(text)


_EXT_PATTERN_RE = re.compile(r"(?i)(?:^|[\s(])(\*?\.[a-z0-9]{2,8})\b")
_MASS_EFFECT_RE = re.compile(
    r"(?i)\b(multiple|mass|many|numerous|all\s+files|thousands|hundreds|"
    r"\d{3,}\s+files|bulk)\b")

_PRIVATE_IP_RE = re.compile(
    r"^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|255\.)")

# Windows/vendor binaries that are expected on a healthy host. Present so a
# defensive agent's own driver is not reported as attacker tooling.
_KNOWN_DEFENSIVE_RE = re.compile(
    r"(?i)(crowdstrike|csagent|falcon|defender|msmpeng|sentinel|carbonblack|"
    r"cylance|sophos|mcafee|symantec|trendmicro|qualys|tanium|velociraptor)")

MAX_PER_CATEGORY = 60


@dataclass
class Ioc:
    category: str
    value: str
    role: str
    confidence: str = "SUSPECTED"
    explanation: str = ""
    why: list[str] = field(default_factory=list)
    claim_ids: list[str] = field(default_factory=list)
    call_ids: list[int] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    count: int = 1
    side: str = ""
    use: list[str] = field(default_factory=list)
    source: str = "prose"
    first_seen: str = ""
    last_seen: str = ""
    compromised: bool = False
    note: str = ""
    # Where a tool output that read evidence shows the value (typed rows,
    # and named values once refresh_sightings checked them), None when not
    # yet checked; the standing they give; the published shared-
    # infrastructure mark; how the role reads; the role the prose wording
    # suggested (internal); who named a value no typed row carries.
    sightings: list[dict] | None = None
    standing: str = ""
    mark: str = ""
    mark_kind: str = ""
    role_label: str = ""
    prose_role: str = ""
    named_by: list[str] = field(default_factory=list)
    search_status: str = ""
    # The entity step's own fields (typed_entities): the sides its typed
    # rows state where they do not agree ([claim, side]), the outside
    # system an attacker account exists on, and the other digests of the
    # file a hash row names.
    dispute: list[list[str]] = field(default_factory=list)
    at: str = ""
    digests: list[str] = field(default_factory=list)

    def key(self) -> tuple[str, str]:
        return (self.category, self.value.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category, "value": self.value, "role": self.role,
            "confidence": self.confidence, "explanation": self.explanation,
            "why": self.why[:4],
            "claim_ids": self.claim_ids, "call_ids": self.call_ids[:12],
            "hosts": self.hosts, "count": self.count,
            "side": self.side, "use": list(self.use), "source": self.source,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "compromised": self.compromised, "note": self.note,
            "sightings": list(self.sightings or []), "standing": self.standing,
            "mark": self.mark, "mark_kind": self.mark_kind, "role_label": self.role_label,
            "prose_role": self.prose_role,
            "named_by": list(self.named_by), "search_status": self.search_status,
            "dispute": [list(d) for d in self.dispute], "at": self.at, "digests": list(self.digests),
        }


def _fold(target: Ioc, ioc: Ioc) -> None:
    """One more belief names the same indicator."""
    target.count += 1
    for cid in ioc.claim_ids:
        if cid not in target.claim_ids:
            target.claim_ids.append(cid)
    for cid in ioc.call_ids:
        if cid not in target.call_ids:
            target.call_ids.append(cid)
    for h in ioc.hosts:
        if h not in target.hosts:
            target.hosts.append(h)
    # What a typed row states (its role, side, use and why) is its own
    # basis: the wording of a belief that only names the value changes none.
    stated = target.source == "typed" and ioc.source != "typed"
    for w in ioc.why:
        if w not in target.why and not stated:
            target.why.append(w)
    if _CONFIDENCE_RANK.get(ioc.confidence, 0) > _CONFIDENCE_RANK.get(target.confidence, 0):
        target.confidence = ioc.confidence
    if not stated and _ROLE_ORDER.index(ioc.role) < _ROLE_ORDER.index(target.role):
        target.role = ioc.role
    if ioc.source == "typed" and target.source != "typed":
        target.source, target.side, target.use = ioc.source, ioc.side, list(ioc.use)
    elif ioc.source == "typed" and target.side == UNDETERMINED and ioc.side not in ("", UNDETERMINED):
        # A side one finding's basis states is the row's, whichever belief
        # came first (the neutral frame leaves the others undetermined).
        target.side, target.use, target.role = ioc.side, list(ioc.use), ioc.role
    target.first_seen = min(filter(None, (target.first_seen, ioc.first_seen)), default=target.first_seen)
    target.last_seen = max(filter(None, (target.last_seen, ioc.last_seen)), default=target.last_seen)
    target.compromised = target.compromised or ioc.compromised
    target.note = target.note or ioc.note
    if ioc.sightings is not None:
        have = {(x.get("call"), x.get("host")) for x in target.sightings or []}
        target.sightings = list(target.sightings or []) + [
            x for x in ioc.sightings if (x.get("call"), x.get("host")) not in have]
    for n in ioc.named_by:
        if n not in target.named_by:
            target.named_by.append(n)


def _repeat(target: Ioc, claim_ids: Iterable[str]) -> None:
    """A belief or a step names a value a typed row already carries: the
    row gains that finding and the count, nothing else. The words around a
    repeat state no role, and the host of the belief that repeats a value
    is not a place the value was seen."""
    target.count += 1
    for cid in claim_ids:
        if cid and cid not in target.claim_ids:
            target.claim_ids.append(cid)


_EXEC_TYPES = frozenset({"file", "path", "hash"})


def _typed_role(side: str, kind: str, value: str, named: bool) -> str:
    """The catalog role of a typed row, from its side and type."""
    if side == "attacker":
        if kind in ("ip", "domain", "url", "email", "credential_id", "cloud_resource"):
            return ATTACKER_INFRA
        if kind == "account":
            return ATTACKER_ACCOUNT
        if kind == "host":
            return ATTACKER_HOST
        if kind == "pattern":
            return PATTERN
        if kind in _EXEC_TYPES and (named or _EXECUTABLE_RE.search(value)):
            return ATTACKER_TOOL
        return ATTACKER_FILE
    if side == "victim":
        return COMPROMISED_HOST if kind == "host" else AFFECTED_ASSET
    if side == "subject":
        return SUBJECT_IDENTIFIER
    if side == UNDETERMINED:
        return UNDETERMINED
    return THIRD_PARTY


_USE_RANK = {u: i for i, u in enumerate(("block", "contain", "hunt", "request", "identify", "scope", "review"))}


def _row_forms(kind: str, value: Any, *, local: bool = True) -> set[str]:
    """Every lower-cased form a typed value takes in prose: the value, a
    URL's or address's host, an ip:port's address. ``local`` adds the forms
    that hold only beside the row in its own finding: a path's file name
    and profile name, a mail address's host, and the host of a URL or an
    ip:port that carries a published shared-infrastructure mark
    (core.indicators.shared_mark). Elsewhere these name another file of
    that name (a typed path is often a system binary's name in the wrong
    folder), another account, the provider, and the service everyone uses
    rather than the attacker's place on it."""
    v = str(value or "").lower()
    if not v:
        return set()
    out = {v}
    if kind in ("path", "file") and local:
        norm = v.replace("\\", "/")
        parts = [x for x in norm.split("/") if x]
        if parts:
            out.add(parts[-1])
        m = re.search(r"/(?:users|home|documents and settings)/([^/]+)/", norm)
        if m:
            out.add(m.group(1))
    if kind in ("url", "domain", "ip") or (local and kind == "email"):
        host = _host_of(v)
        if local or host == v:
            out.add(host)
        else:
            from core.indicators import shared_mark
            if not shared_mark("ip" if kind == "ip" else kind, host if kind == "ip" else v):
                out.add(host)
    return out


def _typed_value_forms(rows: list[dict[str, Any]]) -> set[str]:
    """The forms of a finding's own typed rows (_row_forms): a prose
    candidate of that finding equal to one of them repeats the typed row
    instead of asking for a review of its own."""
    out: set[str] = set()
    for r in rows:
        out |= _row_forms(str(r.get("type") or ""), r.get("value"))
    return out


def _sort_key(i: Ioc) -> tuple:
    return (min((_USE_RANK.get(u, 9) for u in i.use), default=9),
            _ROLE_ORDER.index(i.role) if i.role in _ROLE_ORDER else 99,
            -_CONFIDENCE_RANK.get(i.confidence, 0), -i.count, i.value.lower())


# ── the living lexicon ───────────────────────────────────────────────────

def adversary_tool_terms(*, include_seed: bool = True) -> set[str]:
    """Known adversary tooling: the frozen seed plus whatever the Brain has
    learned from finished runs.

    The Brain half is what keeps this from rotting. A Brain that is empty,
    unreachable or never reviewed simply yields the seed, and behaviour-first
    detection carries the load.
    """
    terms = set(_SEED_TOOL_TERMS) if include_seed else set()
    try:
        from core.brain import store as _brain_store
        notes = getattr(_brain_store, "iter_notes", None)
        if callable(notes):
            for note in notes():
                meta = getattr(note, "meta", None) or {}
                if str(meta.get("type") or "") != "adversary_tool":
                    continue
                if str(meta.get("status") or "active") != "active":
                    continue
                for name in (meta.get("entities") or {}).get("tools") or []:
                    token = str(name or "").strip().lower()
                    if 2 < len(token) < 64:
                        terms.add(token)
    except Exception:  # noqa: BLE001 - the Brain must never break a catalog
        pass
    return terms


# ── context scoring ──────────────────────────────────────────────────────

def _window(text: str, needle: str, width: int = 140) -> str:
    low, target = text.lower(), needle.lower()
    i = low.find(target)
    if i < 0:
        return text[:width * 2]
    return text[max(0, i - width): i + len(target) + width]


_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_LEADING_NOISE_RE = re.compile(
    r"(?i)^(?:and|but|also|then|this|that|it|which|the|a|an|is|was|were|"
    r"are|has|have|had)\s+")

MAX_EXPLANATION = 72


# What the belief says happened, in the reader's words. Matched against the
# sentence around the indicator and rendered as a phrase.
_ACTION_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\binstalled\b.*\b(?:service|driver)\b"), "installed as a service"),
    (re.compile(r"(?i)\bkernel driver\b"), "kernel driver loaded"),
    (re.compile(r"(?i)\binstalled\b"), "installed"),
    (re.compile(r"(?i)\bconnects?\s+to\b|\brelay\b|\bc2\b"), "contacted as remote endpoint"),
    (re.compile(r"(?i)\bexfiltrat"), "linked to exfiltration"),
    (re.compile(r"(?i)\bencrypt"), "used in file encryption"),
    (re.compile(r"(?i)\bstag(?:ed|ing)\b|\barchiv"), "possible staging for exfiltration"),
    (re.compile(r"(?i)\blateral\s+movement\b"), "lateral movement tooling"),
    (re.compile(r"(?i)\bcredential\s+(?:dump|theft|harvest)|mimikatz"), "credential dumping"),
    (re.compile(r"(?i)\bprivilege\s+escalation\b|\bbyovd\b|vulnerable driver"),
     "privilege escalation / BYOVD"),
    (re.compile(r"(?i)\bexecut(?:ed|ion)\b|\bran\b|userassist"), "executed on the host"),
    (re.compile(r"(?i)\bcreated\b"), "created during the incident"),
    (re.compile(r"(?i)\bdropped\b"), "dropped on the host"),
    (re.compile(r"(?i)\bdownloads?\b"), "found in a user download folder"),
)

# Which action phrases can truthfully be said about each kind of indicator.
# An account is not "installed"; a domain is not "a kernel driver".
_PHRASES_BY_ROLE: dict[str, set[str]] = {
    ATTACKER_ACCOUNT: {
        "created during the incident", "linked to exfiltration",
        "credential dumping",
    },
    ATTACKER_INFRA: {
        "contacted as remote endpoint", "linked to exfiltration",
    },
    PATTERN: {"used in file encryption", "linked to exfiltration"},
    COMPROMISED_HOST: {
        "executed on the host", "lateral movement tooling",
        "linked to exfiltration", "used in file encryption",
    },
}

_ROLE_FALLBACK = {
    ATTACKER_TOOL: "attacker tooling",
    ATTACKER_INFRA: "attacker-controlled endpoint",
    ATTACKER_ACCOUNT: "account involved in attacker activity",
    ATTACKER_FILE: "file linked to attacker activity",
    PATTERN: "signature of the attack",
    COMPROMISED_HOST: "host implicated in the activity",
}


# How far a verb can sit from an entity and still be about it.
_ATTRIBUTION_RADIUS = 110


def _spans(text: str, needle: str) -> list[tuple[int, int]]:
    low, target = text.lower(), needle.lower()
    out, i = [], low.find(target)
    while i >= 0:
        out.append((i, i + len(target)))
        i = low.find(target, i + 1)
    return out


def _gap(spans: list[tuple[int, int]], span: tuple[int, int]) -> Optional[int]:
    """Smallest character distance between any of `spans` and `span`."""
    best = None
    for a, b in spans:
        d = 0 if a < span[1] and b > span[0] else min(abs(a - span[1]),
                                                      abs(span[0] - b))
        if best is None or d < best:
            best = d
    return best


def _paren_spans(text: str) -> list[tuple[int, int]]:
    """Balanced ``(...)`` regions — asides that bind to what precedes them."""
    out, stack = [], []
    for i, ch in enumerate(text):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            out.append((stack.pop(), i + 1))
    return out


def _same_clause(text: str, a: tuple[int, int], b: tuple[int, int]) -> bool:
    """False when a parenthetical separates the two spans.

    "The 'tempadmin' account on HOST01 (created by user01) attempted
    logon ... targeting HOST01\\Guest account" — the verb lives inside an aside
    about tempadmin, so proximity alone made Guest read as "created during the
    incident". An aside binds to what it interrupts, never across itself.
    """
    for lo, hi in _paren_spans(text):
        inside_a = lo <= a[0] and a[1] <= hi
        inside_b = lo <= b[0] and b[1] <= hi
        if inside_a != inside_b:
            return False
    return True


def _owns_action(text: str, pattern: re.Pattern, value: str,
                 rivals: list[str]) -> bool:
    """True when `value` is the entity the verb is actually about.

    A belief names several entities and one action. Without this every entity
    in the sentence inherited the verb, so "New local account 'tempadmin' was
    created ... by domain user EXAMPLE\\user01" listed
    user01 as "created during the incident" as well — that account did the
    creating. The verb belongs to whichever named entity sits closest to it,
    which needs no grammar and holds for both active and passive phrasing.
    """
    own = _spans(text, value)
    if not own:
        return True     # value is derived, not quoted — position says nothing
    rival_spans = [(_spans(text, r)) for r in rivals]
    for m in pattern.finditer(text):
        mine = _gap(own, m.span())
        if mine is None or mine > _ATTRIBUTION_RADIUS:
            continue
        if not any(_same_clause(text, sp, m.span()) for sp in own):
            continue
        theirs = [_gap(rs, m.span()) for rs in rival_spans if rs]
        if all(t is None or mine <= t for t in theirs):
            return True
    return False


def _explain(value: str, statement: str, role: str, why: list[str],
             siblings: Sequence[str] = ()) -> str:
    """A short, always-grammatical reason this indicator is listed.

    Built from what the belief says *happened* plus the indicator's role.
    Slicing the sentence and removing the indicator from it would produce
    fragments like "(imagePath)" and unbalanced parentheses — the value is
    already on the line, so the reader needs the meaning, not the leftovers.
    """
    text = _normalize_statement(statement)
    context = _window(text, value, width=_ATTRIBUTION_RADIUS)
    # Phrases describe an *action on a thing*; which actions can sensibly
    # apply depends on what the indicator is. Without this, the driver
    # sentence around an ImagePath made the account read
    # "tempadmin (installed as a service)".
    allowed = _PHRASES_BY_ROLE.get(role)
    # `psexec` / `psexec64.exe` and `driverx` / `driverx.sys` are one thing
    # written two ways, not competitors — their spans overlap, so letting them
    # rival each other robbed the fuller name of its own verb.
    low = value.lower()
    rivals = [v for v in siblings
              if v.lower() != low
              and v.lower() not in low and low not in v.lower()]
    phrases: list[str] = []
    for pattern, phrase in _ACTION_PHRASES:
        if allowed is not None and phrase not in allowed:
            continue
        if phrase in phrases or not pattern.search(context):
            continue
        # ...and the verb has to be about *this* entity, not a bystander.
        if not _owns_action(text, pattern, value, rivals):
            continue
        if any(phrase in q or q in phrase for q in phrases):
            continue          # "installed as a service, installed"
        phrases.append(phrase)
        if len(phrases) == 2:
            break
    if not phrases:
        phrases = [_ROLE_FALLBACK.get(role, "linked to attacker activity")]
    if "known adversary tooling" in why and role == ATTACKER_TOOL:
        phrases.append("known offensive tool")
    text = ", ".join(phrases[:2])
    return text[:MAX_EXPLANATION]


def _statement_is_usable(node: dict) -> bool:
    """Beliefs that describe the investigation rather than the incident are
    not indicator sources."""
    if str(node.get("status") or "") in ("superseded", "withdrawn"):
        return False
    if str(node.get("report_role") or "") in ("gap", "process"):
        return False
    statement = str(node.get("statement") or "")
    if not statement.strip():
        return False
    try:
        from core.answer_synthesis import GAP, classify_statement
        if classify_statement(statement) == GAP:
            return False
    except Exception:  # noqa: BLE001
        pass
    return True


def _role_for(value: str, category: str, context: str,
              tool_terms: set[str]) -> tuple[Optional[str], list[str]]:
    """Decide what this indicator *is*, from the sentence around it."""
    if _NEGATIVE_RE.search(context):
        return None, []          # asserted absence — nothing here is an IOC
    dismissed, suspicion = _dismissal(context)
    if dismissed:
        return None, []          # a value the belief itself dismisses
    why: list[str] = []
    action = _asserted(_ATTACK_ACTION_RE, context)
    malice = _asserted(_MALICE_RE, context) or suspicion
    location = bool(_SUSPICIOUS_LOCATION_RE.search(context))
    low = value.lower()
    named = any(_has_term(t, low) for t in tool_terms)

    if action:
        why.append("attacker action described")
    if malice:
        why.append("dismissal negated by the analyst" if suspicion
                   and not _asserted(_MALICE_RE, context) else "malicious characterisation")
    if location:
        why.append("non-standard location")
    if named:
        why.append("known adversary tooling")

    if category == "ip":
        if not (action or malice):
            return None, []
        why.append("internal address" if _PRIVATE_IP_RE.match(value)
                   else "external address")
        return ATTACKER_INFRA, why
    if category in ("domain", "url", "email"):
        if _SPECIAL_USE_RE.search(_host_of(low)):
            return None, []      # the owner's own directory name
        return (ATTACKER_INFRA, why) if (action or malice) else (None, [])
    if category == "account":
        return (ATTACKER_ACCOUNT, why) if (action or malice) else (None, [])
    if category == "host":
        return (COMPROMISED_HOST, why) if (action or malice) else (None, [])
    if category == "hash":
        return (ATTACKER_FILE, why) if (action or malice) else (None, [])
    if category == "pattern":
        return PATTERN, why or ["mass-effect signature"]
    if category == "file":
        if _KNOWN_DEFENSIVE_RE.search(value) or _KNOWN_DEFENSIVE_RE.search(context):
            return None, []      # the defender's own agent is not an IOC
        executable = bool(_EXECUTABLE_RE.search(value)) or named
        # Corroboration beyond the sentence's framing is required of every
        # executable, not just of a listed set of ordinary ones. A belief
        # that describes attacker activity makes *every* binary it names
        # look implicated: a UserAssist claim that lists the ordinary programs
        # a user ran (mstsc.exe, taskmgr.exe, ...) would promote the whole
        # Windows shell. The alternative — enumerating the binaries that ship
        # with the OS — is a list that is never complete and never current.
        # "The attacker ran X" is also not something a responder can
        # act on; malice or a staging location is. A lexicon name never
        # promotes on its own: it only makes a corroborated file a tool.
        if executable and (malice or location):
            return ATTACKER_TOOL, why
        if malice or (action and location):
            return ATTACKER_FILE, why
        return None, []
    return None, []


def _confidence_for(node_conf: Any) -> str:
    """Never exceed the belief's own confidence; a name match may not
    promote a SUSPECTED belief to CONFIRMED."""
    base = str(node_conf or "SUSPECTED").upper()
    return base if base in _CONFIDENCE_RANK else "SUSPECTED"


# ── candidate harvesting ─────────────────────────────────────────────────

def statement_candidates(statement: str, tool_terms: Iterable[str] = ()) -> list[tuple[str, str]]:
    """The (category, value) pairs one belief's statement names: the public
    name of the harvester the catalogue builds its prose rows from, for the
    readers that need a statement's names (the answer check's lexicon of
    accounts and hosts). ``tool_terms`` are the tool names to read as files
    when written as words (the catalogue passes the Brain's adversary tool
    terms; a caller without them passes none)."""
    return _candidates(statement, set(tool_terms))


def _candidates(statement: str, tool_terms: set[str]) -> list[tuple[str, str]]:
    """(category, value) pairs mentioned by one belief."""
    statement = _normalize_statement(statement)
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    scopes = _cue_scopes(statement)
    low_statement = statement.lower()

    def cued(low: str) -> bool:
        i = low_statement.find(low)
        return i >= 0 and any(a <= i < b for a, b in scopes)

    def add(cat: str, val: str) -> None:
        val = (val or "").strip().strip(".,;:)('\"")
        if not val or len(val) > 200:
            return
        low = val.lower()
        if cat == "account" and _SPECIAL_USE_RE.search(low):
            cat = "domain"           # a directory name written like a principal
        if cat == "account" and (low in _NOT_A_PRINCIPAL or low in _NOT_A_HOST
                                 or len(low) < 3):
            return
        if cat == "host" and low in _NOT_A_HOST:
            return
        if cat == "file" and "." in low:
            # A name.ext shape is not enough: a dotted token is a file, a
            # domain, an internal name, a newsgroup or a person-style name.
            kind = _dotted_kind(low, cued=cued(low))
            if kind in ("domain", "internal"):
                cat = "domain"
            elif kind != "file":
                return
        elif cat == "domain":
            host_part = _host_of(low)
            if "://" in low:
                if not _url_host_ok(host_part):
                    return
            else:
                kind = _dotted_kind(host_part, cued=cued(host_part))
                if kind == "file" and host_part == low:
                    cat = "file"         # a renamed document the domain shape caught
                elif kind not in ("domain", "internal"):
                    return
        elif cat == "url":
            if not _url_host_ok(_host_of(low)):
                return
        elif cat == "email":
            # The part after "@" is a host, judged as a URL's host is and never
            # by the file-name rules (pl, sh, so, md and zip are extensions and
            # delegated domains alike); a special-use host stays out.
            host = low.rsplit("@", 1)[-1]
            if not _url_host_ok(host) or _SPECIAL_USE_RE.search(host):
                return
        k = (cat, low)
        if k not in seen:
            seen.add(k)
            out.append((cat, val))

    # A multi-word group name written DOMAIN\Word Word ("CORP\Remote
    # Management Users"): the account reader stops at the space and would
    # make its first word a principal. Skipped only when every occurrence is
    # a title-case word with no digit, dot, underscore or $ whose run of
    # capitalised words after it ends in a plural shape (a final s, not ss:
    # Users, Operators, Admins); a logon name before "Logon Type" or "RDP"
    # stays, and in doubt the row stays. Ceiling: a title-case name before
    # a capitalised word in s, a verb or a plural noun ("CORP\Jdoe
    # Connects ...", "CORP\Administrator Logon Events"), is missed.
    from core.entities import _ACCOUNT_RE
    group_shaped: dict[str, bool] = {}
    for m in _ACCOUNT_RE.finditer(statement):
        word = m.group(2)
        run = re.match(r"(?:\s+[A-Z][A-Za-z]*)+", statement[m.end():])
        last = run.group(0).split()[-1] if run else ""
        shaped = (word.isalpha() and word[:1].isupper() and word[1:].islower()
                  and last.endswith("s") and not last.endswith("ss"))
        key = f"{m.group(1).lower()}/{word.lower()}"
        group_shaped[key] = group_shaped.get(key, True) and shaped

    try:
        from core.entities import extract
        for ent in extract(statement):
            kind, _, value = ent.partition(":")
            if not value:
                continue
            if kind == "ip":
                add("ip", value)
            elif kind == "host":
                add("host", value)
            elif kind == "account":
                # DOMAIN\user only when the left part could be a domain: a
                # directory name in that position is a path, not a principal.
                dom = value.split("/")[0].lower() if "/" in value else ""
                if dom and (dom in _NOT_A_HOST or dom in _NOT_A_PRINCIPAL or group_shaped.get(value.lower())):
                    continue
                add("account", value.split("/")[-1])
            elif kind == "email":
                add("email", value)
            elif kind == "url":
                # A URL is one value of its own type; a scheme-less form is
                # judged as the name it is.
                add("url" if "://" in value else "domain", value)
            elif kind == "file":
                add("file", value)
            elif kind in ("md5", "sha1", "sha256"):
                add("hash", value)
    except Exception:  # noqa: BLE001
        pass

    # Accounts are usually implied by a path, not written as DOMAIN\user.
    for rx in (_ACCOUNT_PATH_RE, _HOME_PATH_RE):
        for m in rx.finditer(statement):
            add("account", m.group(1))
    for m in _NAMED_USER_RE.finditer(statement):
        token = named_user(m)[0].rstrip("\\").split("\\")[-1]
        if token and written_as_principal(token, statement):
            add("account", token)

    # Domains written in prose, including host:port forms that are not URLs.
    for m in _DOMAIN_RE.finditer(statement):
        add("domain", m.group(1))

    # Tool names that appear as words rather than filenames ("Mimikatz
    # driver", "an Rclone upload").
    # A bare term adds nothing when a file candidate already carries it
    # ("psexec" beside "PsExec64.exe").
    files = [v.lower().replace("\\", "/").rsplit("/", 1)[-1] for c, v in out if c == "file"]
    for term in tool_terms:
        if _has_term(term, low_statement) and not any(_carries(f, term) for f in files):
            add("file", term)

    # A mass-effect statement contributes one pattern, never its members.
    if _MASS_EFFECT_RE.search(statement):
        for m in _EXT_PATTERN_RE.finditer(statement):
            ext = m.group(1)
            if not ext.lower().endswith((".exe", ".dll", ".sys")):
                add("pattern", ext if ext.startswith("*") else "*" + ext)
    # The host of a URL the statement writes is that URL, not a second
    # value: the name alone would be typed again as a domain or a file.
    url_hosts = {_host_of(v) for c, v in out if c == "url"}
    if url_hosts:
        out = [(c, v) for c, v in out if not (c in ("domain", "file") and v.lower() in url_hosts)]
    return out


def _suppressed(category: str, value: str) -> bool:
    """Case-derived suppression: our own evidence and outputs."""
    low = value.lower()
    if category == "ip" and re.match(r"^(?:0\.|127\.|255\.|169\.254\.)", low):
        return True
    if category in ("file", "pattern"):
        try:
            from core.artifact_value import artifact_score
            # A forensic artifact we parsed is evidence, not an indicator;
            # an executable never is one (a deleted binary's Recycle Bin
            # record is named like a record and is still a binary).
            if artifact_score(value)[0] >= 55 and not _EXECUTABLE_RE.search(low):
                return True
        except Exception:  # noqa: BLE001
            pass
        if re.search(r"(?i)\.(csv|json|jsonl|md|txt|log|db)$", low):
            return True
        # A user document that ransomware encrypted is a victim, not an
        # indicator — the "*.locked" pattern already carries that fact, and
        # enumerating them is precisely the flood this module prevents.
        if _VICTIM_DOC_RE.search(low):
            return True
        # NTFS/OS structures named in a timeline are observations, not drops.
        if low.lstrip("$") in ("recycle.bin", "mft", "logfile", "extend",
                               "usnjrnl", "boot", "ntds.dit", "sam", "system",
                               "software", "security"):
            return True
    return False


# ── the catalog ──────────────────────────────────────────────────────────

def _not_exported(refused: list[dict[str, Any]], *buckets: dict[tuple[str, str], Ioc]) -> list[dict[str, Any]]:
    """The refused rows still owed to the reader, one per value with every
    finding that typed it. A value the catalog lists anyway (typed by another
    belief under any type, or read from a belief's wording) is left out, as
    is one whose suggested digest is listed and a hash within two edits of
    a listed one (the slip it was)."""
    from core.indicators import within_edits
    listed = {i.value.lower() for b in buckets for i in b.values()}
    hashes = [i.value.lower() for b in buckets for i in b.values() if i.category == "hash"]
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in refused:
        key = (r["category"], r["value"].lower())
        if (key[1] in listed or (r["suggested"] and r["suggested"].lower() in listed)
                or (r["category"] == "hash" and any(within_edits(key[1], h) is not None for h in hashes))):
            continue
        prev = rows.get(key)
        if prev is None:
            rows[key] = dict(r)
            continue
        prev["claim_ids"] += [c for c in r["claim_ids"] if c not in prev["claim_ids"]]
        prev["finding_call_ids"] += [c for c in r["finding_call_ids"]
                                     if c not in prev["finding_call_ids"]]
        prev["hosts"] += [h for h in r["hosts"] if h not in prev["hosts"]]
        if r["confidence"] in ("CONFIRMED", "LIKELY"):
            prev["confidence"] = r["confidence"]
    return list(rows.values())


# How a row's role reads when the analyst did not state one.
_NAMED_NO_ROLE = "named, role not stated"
_PROSE_NO_ROLE = "not stated"
_UNCHECKED = "sighting unchecked"
_UNLOCATED = "seen, location unresolved"
_ELSEWHERE = "seen elsewhere in this evidence"
_BLOCKING_USES = ("block", "contain")


def standing_of(sightings: list[dict] | None, claim_hosts: Iterable[str]) -> str:
    """Where a row's sightings stand: ``cited`` (a cited located sighting),
    ``same_host`` (an uncited located sighting on the finding's host),
    ``elsewhere`` (located sightings on other hosts or host-less evidence
    only), ``unlocated`` (sightings, none located), ``none`` (checked, no
    sighting) or ``unchecked`` (not yet checked)."""
    if sightings is None:
        return "unchecked"
    if not sightings:
        return "none"
    located = [s for s in sightings if s.get("located")]
    if not located:
        return "unlocated"
    if any(s.get("cited") for s in located):
        return "cited"
    hosts = {str(h).lower() for h in claim_hosts if h}
    if any(str(h or "").lower() in hosts for s in located for h in _sighting_hosts(s)):
        return "same_host"
    return "elsewhere"


def _sighting_hosts(sighting: dict) -> list[str]:
    """The hosts behind one sighting: its host, and for a transform placed
    by its input every host whose evidence shows that input."""
    return [h for h in dict.fromkeys([sighting.get("host"), *(sighting.get("via_hosts") or [])]) if h]


def _shared_note() -> dict[str, Any]:
    try:
        from core import shared_infrastructure as si
        return {"path": "share/.common/shared_infrastructure.json", "built": si.built(),
                "missing": si.missing(), "on": si.shared_edge_on()}
    except Exception:  # noqa: BLE001
        return {"path": "", "built": "", "missing": True, "on": False}


def _search_status(case_dir: str | os.PathLike, value: str) -> str:
    """What the pivot ledger says about the searches for a value: "n sources
    searched", "k pending", "b blocked" (core.ioc_pivots), or under the
    estate count, which fills counts and no targets, "counted on N tables,
    k with rows": a statement about the tables counted, never about every
    output (a disk, memory or raw text is not counted). "not counted" when
    the estate count ran and holds nothing for the value."""
    try:
        from core.ioc_pivots import load_pivots
        pivots = load_pivots(case_dir).get("pivots") or {}
    except Exception:  # noqa: BLE001
        return ""
    v = str(value or "").casefold()
    hit = next((p for k, p in pivots.items() if v and k.split(":", 1)[-1].casefold() == v), None) or {}
    targets = list((hit.get("targets") or {}).values())
    bits = [f"{targets.count('searched')} sources searched"] if targets.count("searched") else []
    bits += [f"{targets.count(st)} {st}" for st in ("pending", "blocked") if targets.count(st)]
    counts = hit.get("counts") or {}
    if counts:
        rows = sum(1 for c in counts.values() if isinstance(c, dict) and int(c.get("full") or 0))
        bits.append(f"counted on {len(counts)} table{'s' if len(counts) != 1 else ''}, {rows} with rows")
    if bits:
        return ", ".join(bits)
    return "not counted" if any(p.get("counts") for p in pivots.values()) else "not searched"


_SEEN_REFUSED = "seen, refused at record time"


def _place_by_sightings(case_dir, actionable: dict, review: dict, affected: dict, context: dict,
                        refused: list[dict[str, Any]], frame: str, use_for) -> list[dict[str, Any]]:
    """The sighted catalogue (ATLAS_IOC_SIGHTED_CATALOG): a value stands in
    the lists where a tool output that read evidence shows it.

    Typed rows: block and contain need a cited or same-host located
    sighting; a row seen only elsewhere keeps its other uses and puts
    block or contain to review; a row seen only unlocated goes to review for
    every use; a checked row no call shows is context; a row recorded
    before sightings existed stays listed as unchecked. Values named
    without a typed row (prose, a step, the brief, the threat context) are
    review when a call shows them (the role as not stated), context when
    none does, review as unchecked until refresh_sightings checked them.
    A typed row refused for presence at record time is context until a
    call shows it, then review (seen, refused at record time). Every row
    carries its published shared-infrastructure mark. Returns the refused
    rows that stay not exported (the malformed ones)."""
    from core.indicators import brief_values, load_named_sightings, named_key, shared_mark, threat_values
    from core.shared_infrastructure import mark_text
    named = load_named_sightings(case_dir)

    def marked(i: Ioc) -> None:
        m = shared_mark(i.category, i.value)
        if m:
            i.mark, i.mark_kind = mark_text(m), m["mark"]

    for key in list(actionable):
        i = actionable[key]
        marked(i)
        i.standing = standing_of(i.sightings, i.hosts)
        for s in i.sightings or []:
            for h in _sighting_hosts(s):
                if h not in i.hosts:
                    i.hosts.append(h)
        if i.standing == "unchecked":
            i.role_label = _UNCHECKED
        elif i.standing == "elsewhere":
            uses = [u if u not in _BLOCKING_USES else "review" for u in i.use]
            i.use = list(dict.fromkeys(uses))
            i.role_label = _ELSEWHERE
        elif i.standing == "unlocated":
            i.use, i.role_label = ["review"], _UNLOCATED
            review[key] = actionable.pop(key)
        elif i.standing == "none":
            i.use, i.role_label = ["review"], "not seen in this evidence"
            context[key] = actionable.pop(key)
    for bucket in (review, affected):
        for key in list(bucket):
            i = bucket[key]
            marked(i)
            if i.source != "prose":
                i.standing = standing_of(i.sightings, i.hosts)
                if i.standing == "elsewhere":
                    # An owner's account the attacker used is contained on
                    # the same footing as an attacker row: not on a
                    # sighting from another host alone.
                    i.use = list(dict.fromkeys(u if u not in _BLOCKING_USES else "review" for u in i.use))
                continue
            found = named.get(named_key(i.category, i.value))
            if found is None:
                i.standing, i.role_label = "unchecked", _UNCHECKED
                continue
            i.sightings = list(found)
            i.standing = standing_of(found, i.hosts)
            if not found:
                if bucket is review:
                    i.role_label = i.role_label or "not seen in this evidence"
                    context[key] = review.pop(key)
                continue
            if bucket is review and i.role_label != _NAMED_NO_ROLE:
                i.prose_role, i.role, i.side, i.role_label = i.role, THIRD_PARTY, "", _PROSE_NO_ROLE
    # The brief's and the threat context's values: values, never roles.
    for origin, values in (("brief", brief_values(case_dir)), ("threat context", threat_values(case_dir))):
        for kind, value in values:
            key = (kind, value.lower())
            for bucket in (actionable, review, affected, context):
                if key in bucket:
                    if origin not in bucket[key].named_by:
                        bucket[key].named_by.append(origin)
                    break
            else:
                found = named.get(named_key(kind, value))
                i = Ioc(category=kind, value=value, role=THIRD_PARTY, explanation=f"named by the {origin}",
                        why=[f"named by the {origin}"], side="", use=["review"], source="prose",
                        role_label=_NAMED_NO_ROLE, named_by=[origin],
                        sightings=list(found) if found is not None else None)
                marked(i)
                i.standing = standing_of(i.sightings, [])
                (review if found else context)[key] = i
    for i in context.values():
        i.search_status = _search_status(case_dir, i.value)
    # A typed row refused because no call showed it is context until a call
    # shows it (refresh_sightings re-checks it); then it is review, seen but
    # refused at record time, its stated role kept as prose_role only. A
    # malformed one stays not exported.
    kept: list[dict[str, Any]] = []
    for r in refused:
        if r.get("refusal") == "presence":
            key = (r.get("category") or "", str(r.get("value") or "").lower())
            found = named.get(named_key(key[0], str(r.get("value") or "")))
            if found and not any(key in b for b in (actionable, review, affected)):
                kind, value = key[0], str(r.get("value") or "")
                side = str(r.get("side") or "")
                i = Ioc(category=kind, value=value, role=THIRD_PARTY,
                        explanation=str(r.get("reason") or ""), claim_ids=list(r.get("claim_ids") or []),
                        hosts=list(r.get("hosts") or []), side="", use=["review"], source="typed",
                        role_label=_SEEN_REFUSED, sightings=list(found),
                        prose_role=_typed_role(side, kind, value, False) if side else "")
                marked(i)
                i.standing = standing_of(i.sightings, i.hosts)
                context.pop(key, None)
                review[key] = i
                continue
            if found:
                continue
            if key not in context:
                i = Ioc(category=r.get("category") or "", value=str(r.get("value") or ""), role=THIRD_PARTY,
                        explanation=str(r.get("reason") or ""), claim_ids=list(r.get("claim_ids") or []),
                        hosts=list(r.get("hosts") or []), side="", use=["review"], source="typed",
                        role_label="not seen in this evidence", sightings=[], standing="none")
                marked(i)
                i.search_status = _search_status(case_dir, i.value)
                context[key] = i
            continue
        kept.append(r)
    return kept


def _baseline_basis(case_dir: str | os.PathLike, assets: dict[str, Any]) -> str:
    """The baseline's part of the own-asset basis in plain words: the system
    baseline, or why no profile was taken (core.baseline.load_status)."""
    if any("baseline" in e.get("sources", []) for e in assets["values"].values()):
        return ", system baseline"
    try:
        from core.baseline import load_status
        images = load_status(case_dir).get("images") or {}
    except Exception:  # noqa: BLE001
        images = {}
    if not images:
        return "; no system baseline: no Windows installation was profiled"
    (first, why), more = next(iter(images.items())), len(images) - 1
    return (f"; no system baseline: {first + ': ' if first else ''}{why}"
            + (f" (and {more} more image{'s' if more > 1 else ''} not taken)" if more > 0 else ""))


class Entities(dict):
    """``(type, value) -> Ioc``: every live typed row of a case, one row per
    entity. ``alias`` maps the key of a row folded into another (a bare
    account name, a sibling digest) to its entity's key; ``forms`` maps
    each lower-cased form an entity's value takes in prose to the keys of
    the entities that carry it."""

    def __init__(self) -> None:
        super().__init__()
        self.alias: dict[tuple[str, str], tuple[str, str]] = {}
        self.forms: dict[str, set[tuple[str, str]]] = {}

    def of(self, kind: str, value: str) -> "Ioc | None":
        key = (str(kind), str(value).lower())
        return self.get(self.alias.get(key, key))


def _merge_side(stated: list[tuple[str, str, bool]], *, home: bool,
                own: str = "", owner_named: bool = True) -> tuple[str, bool, list[list[str]], str]:
    """One side for an entity from the sides its typed rows state, each as
    ``(claim, side, held at LIKELY or above)``; returns ``(side,
    compromised, dispute, note)``.

    Equal sides stand and undetermined yields to a stated side. A side
    only findings below LIKELY state never disputes one a finding at LIKELY
    or above states: it is folded as a note, in either direction. On an
    own asset (``own``: the frame's own side, "" for any other value and
    where no owner is named) a finding that states the own side settles it,
    and the other sides are noted. Attacker and victim on a value that
    sits inside the owner's perimeter (``home``: a private address) is the
    owner's value, used by the attacker (``owner_named`` False: the neutral
    frame, whose note says the perimeter, not an owner). Any other disagreement leaves the
    side undetermined and names who stated what (``dispute``): no use
    stands on the value until a finding settles it.

    The frames, with core.indicators.reside run on every row before its
    side comes here. Incident: a stated attacker on an own asset is already
    the victim's, marked compromised. Neutral: a stated attacker on an
    asset the brief lists is already undetermined, so a stated victim
    stays the victim. Subject: a stated attacker on an own asset or on a
    subject identifier is already the subject's; there is no perimeter
    rule, and every other pair on a value that is no own asset is a
    dispute."""
    def sides(rows: list[tuple[str, str, bool]]) -> list[str]:
        return list(dict.fromkeys(s for _c, s, _h in rows if s and s != UNDETERMINED))
    top = sides([x for x in stated if x[2]])
    pool = [x for x in stated if x[2]] if top else stated
    have = sides(pool)
    note = "; ".join(dict.fromkeys(
        f"{c} states {s} below LIKELY, not taken" for c, s, h in stated
        if top and not h and s not in ("", UNDETERMINED) and s not in top))
    if len(have) <= 1:
        return (have[0] if have else UNDETERMINED), False, [], note
    if own and own in have:
        other = "; ".join(dict.fromkeys(f"{c} states {s} for an own asset, not taken"
                                        for c, s, _h in pool if s in have and s != own))
        return own, False, [], "; ".join(x for x in (other, note) if x)
    if home and set(have) == {"attacker", "victim"}:
        by = {s: ", ".join(dict.fromkeys(c for c, x, _h in pool if x == s and c)) for s in have}
        text = (f"stated attacker by {by['attacker']} and victim by {by['victim']}: "
                + ("the owner's, used by the attacker" if owner_named
                   else "inside the perimeter (a private address), used by the attacker"))
        return "victim", True, [], "; ".join(x for x in (text, note) if x)
    dispute = [list(d) for d in dict.fromkeys((c, s) for c, s, _h in pool if s in have)]
    return UNDETERMINED, False, dispute, note


def _stated(stmts: list[dict[str, Any]]) -> list[tuple[str, str, bool]]:
    return [(str(s["node"].get("id") or ""), str(s["row"].get("side") or ""),
             str(s["node"].get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")) for s in stmts]


def _own_of(frame: str, stmts: list[dict[str, Any]]) -> str:
    """The own side _merge_side settles an own asset by: the frame's own
    side when a row of the value is an own asset, else ""."""
    return {"incident": "victim", "subject": "subject"}.get(frame, "") if any(s.get("own") for s in stmts) else ""


def _entity(key: tuple[str, str], stmts: list[dict[str, Any]], *, frame: str,
            assets: dict[str, Any], tool_terms: set[str]) -> Ioc:
    """The one row of an entity from the typed rows that state it (each
    with its finding): the merged side, and the role, use and why that
    follow from it."""
    from core.indicators import is_private_ip, realm_is_own, use_for
    kind, value = key[0], str(stmts[0]["row"]["value"])
    stated = _stated(stmts)
    side, used, dispute, merge_note = _merge_side(
        stated, home=frame != "subject" and kind == "ip" and is_private_ip(value),
        own=_own_of(frame, stmts), owner_named=frame != "neutral")
    rows = [s["row"] for s in stmts]
    compromised = used or any(r.get("compromised") for r in rows if r.get("side") == side)
    # A merged row names the finding behind each note, as the record-time
    # note of a single row names its asset.
    several = len({c for c, _s, _h in stated}) > 1
    notes = [f"{r['note']} ({c})" if several and c else str(r["note"])
             for r, (c, _s, _h) in zip(rows, stated) if r.get("note") and r.get("side") == side]
    note = "; ".join(dict.fromkeys(x for x in (*notes, merge_note) if x))
    # The realm stands only when every row that states the attacker side
    # states the same one, and it is none of the case's own systems as the
    # own-asset set is now (a binding may be younger than the row).
    realms = {str(r.get("at") or "") for r in rows if r.get("side") == "attacker"}
    at = next(iter(realms)) if side == "attacker" and len(realms) == 1 else ""
    if at and realm_is_own(assets, at):
        at = ""
    named = any(_has_term(t, value.lower()) for t in tool_terms)
    role = _typed_role(side, kind, value, named)
    why = (["stated by the analyst"] + (["known adversary tooling"] if named else [])
           + (["used by the attacker"] if compromised else []))
    base = next((s for s in stmts if s["row"].get("side") == side), stmts[0])["node"]
    statement = _normalize_statement(str(base.get("statement") or ""))
    checked = [r for r in rows if "sightings" in r]
    sightings: list[dict] | None = None
    if checked:
        sightings, have = [], set()
        for r in checked:
            for x in r.get("sightings") or []:
                if (x.get("call"), x.get("host")) not in have:
                    have.add((x.get("call"), x.get("host")))
                    sightings.append(x)
    digests: list[str] = []
    if kind == "hash":
        # One value per algorithm over every sighting, else none of it.
        per: dict[str, set[str]] = {}
        for x in sightings or []:
            for algo, v in (x.get("digests") or {}).items():
                per.setdefault(str(algo), set()).add(str(v).lower())
        digests = [next(iter(v)) for _a, v in sorted(per.items()) if len(v) == 1]
        digests += [str(r["value"]).lower() for r in rows]
        digests = [d for d in dict.fromkeys(digests) if d != value.lower()]
    claims, calls, hosts = [], [], []
    for s in stmts:
        node = s["node"]
        src = node.get("source_finding_call_id")
        ids = ([src] if isinstance(src, int) else []) + [
            c for c in (node.get("input_call_ids") or []) if isinstance(c, int)]
        for seen, new in ((claims, [str(node.get("id") or "")]), (calls, ids[:12]),
                          (hosts, [str(node.get("host") or "")])):
            seen.extend(x for x in new if x and x not in seen)
    return Ioc(category=kind, value=value, role=role,
               confidence=max((_confidence_for(s["node"].get("confidence")) for s in stmts),
                              key=lambda c: _CONFIDENCE_RANK.get(c, 0)),
               explanation=_explain(value, statement, role, why, [value]) if role in _ROLE_FALLBACK else note,
               why=why, claim_ids=claims, call_ids=calls, hosts=hosts, count=len(stmts), side=side,
               use=use_for(frame, side, kind, value, realm=at, compromised=compromised), source="typed",
               first_seen=min((str(r["first_seen"]) for r in rows if r.get("first_seen")), default=""),
               last_seen=max((str(r["last_seen"]) for r in rows if r.get("last_seen")), default=""),
               compromised=compromised, note=note, sightings=sightings, dispute=dispute, at=at,
               digests=digests)


def typed_entities(case_dir: str | os.PathLike, *, nodes: list | None = None, frame: str | None = None,
                   assets: dict[str, Any] | None = None) -> Entities:
    """The entity step: every typed row of the case's live beliefs as one
    row per entity, before any row is placed in a list, so each reader of a
    typed side (the catalogue, the plan's steps, the provider requests)
    reads the same one. No prose is read and no sighting is looked up.

    Per row: in the neutral frame a side its finding's own basis does not
    state is undetermined; then the own-asset and subject rules of the
    record-time check (core.indicators.reside) against the own-asset set as
    it is now, and a row with no stated side on an own asset is the own
    side's. Per finding: an own asset the finding states as the source of
    activity is marked used by the attacker when the finding names
    something of the attacker's or carries a validated ATT&CK technique
    (core.indicators.mark_acting). Rows of one value meet in _merge_side. Two keys are one
    entity when a hash row's sightings name the other as a digest of the
    same file, or when one is the bare name of the single qualified
    account of that name (DOMAIN\\name, name@domain) and their sides do not
    dispute; a name qualified by a case host is a local account, so the
    bare name joins it only when no host of the bare rows is another case
    host (a built-in name exists on every host).

    A fresh result per call: the caller places and marks its rows. The
    plan keeps one per belief state (core.recommendations._plan_inputs); a
    cache here would have to know the own-asset set, the tool lexicon and
    the shared-infrastructure lists its sides and uses read."""
    from core.indicators import _own, _own_side, frame_for, mark_acting, reside, rows_of
    if nodes is None:
        try:
            from core.claim_graph import load_graph
            nodes = list((load_graph(case_dir).get("nodes") or {}).values())
        except Exception:  # noqa: BLE001
            nodes = []
    if frame is None:
        frame = frame_for(case_dir)
    try:
        from core.own_assets import lookup, own_assets
        assets = own_assets(case_dir) if assets is None else assets
    except Exception:  # noqa: BLE001
        assets, lookup = {"values": {}, "hosts": []}, (lambda *_a, **_k: None)
    own_side = _own_side(frame)
    tool_terms = adversary_tool_terms()
    subject_ids: set[str] | None = None

    def subject() -> set[str]:
        nonlocal subject_ids
        if subject_ids is None:
            try:
                from core.case_config import get_subject_identifiers
                subject_ids = set(get_subject_identifiers(case_dir))
            except Exception:  # noqa: BLE001
                subject_ids = set()
        return subject_ids

    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for node in nodes:
        if not isinstance(node, dict) or node.get("status") in ("superseded", "withdrawn") \
                or node.get("kind") == "observation":
            continue
        sided: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
        for r in rows_of(node):
            row = dict(r)
            side = str(row.get("side") or "")
            if frame == "neutral" and side and side != UNDETERMINED and not _side_stated(r, node):
                # No owner named: a side stands only on its finding's own
                # basis (the moment the attacker acted, shown by an output;
                # or a finding at LIKELY or above after its evaluation).
                side = UNDETERMINED
            row["side"] = side
            hit = _own(assets, row)
            reside(row, frame, hit, subject)
            if hit and row["side"] == UNDETERMINED and own_side != UNDETERMINED:
                row["side"] = own_side
            sided.append((row, hit))
            groups.setdefault((str(row["type"]), str(row["value"]).lower()), []).append(
                {"row": row, "node": node, "own": bool(hit)})
        # What an own asset did in this finding (core.indicators.mark_acting):
        # decided over the finding's rows together, after each was sided.
        mark_acting(sided, frame, technique=bool(node.get("validated_techniques")))

    alias: dict[tuple[str, str], tuple[str, str]] = {}

    def find(key: tuple[str, str]) -> tuple[str, str]:
        while key in alias:
            key = alias[key]
        return key

    for key in [k for k in groups if k[0] == "hash"]:
        per: dict[str, set[str]] = {}
        for s in groups[key]:
            for x in s["row"].get("sightings") or []:
                for algo, v in (x.get("digests") or {}).items():
                    per.setdefault(str(algo), set()).add(str(v).lower())
        for values in per.values():
            other = ("hash", next(iter(values)))
            if len(values) == 1 and other in groups and find(other) != find(key):
                a, b = find(key), find(other)
                keep, fold = (a, b) if len(a[1]) >= len(b[1]) else (b, a)
                alias[fold] = keep

    def case_host(name: str) -> str:
        hit = lookup(assets, name, "host") if name else None
        return str(hit.get("host") or hit.get("value") or "").casefold() if hit and hit.get("type") == "host" else ""

    accounts = [k for k in groups if k[0] == "account"]
    for key in accounts:
        if "\\" in key[1] or "@" in key[1]:
            continue
        full = [k for k in accounts if k != key and k[1].split("\\")[-1].split("@")[0] == key[1]]
        if len(full) != 1:
            continue
        local = case_host(full[0][1].split("\\")[0]) if "\\" in full[0][1] else ""
        seen_on = {case_host(str(h or "")) for s in groups[key]
                   for h in (s["node"].get("host"), *(x for sg in s["row"].get("sightings") or []
                                                      for x in _sighting_hosts(sg)))}
        if local and seen_on - {"", local}:
            continue
        both = groups[full[0]] + groups[key]
        if not _merge_side(_stated(both), home=False, own=_own_of(frame, both))[2]:
            alias[key] = full[0]

    out = Entities()
    members: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for key in groups:
        members.setdefault(find(key), []).append(key)
    for key, keys in members.items():
        keys.sort(key=lambda k: k != key)          # the entity's own rows first
        ioc = _entity(key, [s for k in keys for s in groups[k]], frame=frame, assets=assets,
                      tool_terms=tool_terms)
        out[key] = ioc
        for k in keys:
            if k != key:
                out.alias[k] = key
            for form in _row_forms(k[0], k[1], local=False):
                out.forms.setdefault(form, set()).add(key)
        for d in ioc.digests:
            out.forms.setdefault(d, set()).add(key)
    return out


def build_catalog(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Curated indicators for a case, derived purely from recorded beliefs.

    Deterministic, side-effect free and safe to call at any point in a run:
    a half-finished claim graph simply yields a smaller catalog. Typed rows
    (stated by the analyst at record time, checked against the cited
    output) are the actionable list; every value parsed from a belief's
    prose is a review row, never a block item; a value that is one of the
    case's own assets is an affected asset (incident frame) or a subject
    identifier (subject frame), whatever the prose says about it. The
    typed rows come from the entity step (typed_entities), one row per
    entity, and are placed before any prose is read; a prose value that is
    a form of one, in whichever finding, repeats it (_repeat).
    """
    from core.indicators import frame_for, rows_of, use_for
    try:
        from core.claim_graph import load_graph
        nodes = list((load_graph(case_dir).get("nodes") or {}).values())
    except Exception:  # noqa: BLE001
        nodes = []
    try:
        from core.own_assets import lookup, own_assets
        assets = own_assets(case_dir)
    except Exception:  # noqa: BLE001
        assets, lookup = {"values": {}, "hosts": []}, (lambda *_a, **_k: None)
    frame = frame_for(case_dir)
    from core.indicators import _own_side
    own_side = _own_side(frame)
    tool_terms = adversary_tool_terms()
    from core.indicators import sighted_catalog_on
    sighted = sighted_catalog_on()

    actionable: dict[tuple[str, str], Ioc] = {}
    review: dict[tuple[str, str], Ioc] = {}
    affected: dict[tuple[str, str], Ioc] = {}
    refused: list[dict[str, Any]] = []

    def place(ioc: Ioc) -> None:
        bucket = (affected if ioc.side == own_side and ioc.role in (AFFECTED_ASSET, COMPROMISED_HOST, SUBJECT_IDENTIFIER) and frame != "subject"
                  else affected if (frame == "subject" and ioc.side == "subject" and ioc.source == "prose")
                  else review if ioc.source == "prose"
                  else actionable)
        prev = bucket.get(ioc.key())
        if prev is None:
            bucket[ioc.key()] = ioc
        else:
            _fold(prev, ioc)

    entities = typed_entities(case_dir, nodes=nodes, frame=frame, assets=assets)
    for ent in entities.values():
        place(ent)

    def repeats(category: str, value: str, node_id: str) -> bool:
        """Whether a prose value is a form of a typed entity of any finding
        (its value, a digest of the same file, or for a bare name or an
        address the host of a typed URL that is not shared infrastructure):
        the one entity it names gains the finding; a form several entities
        share adds no row and no link. A prose URL repeats only an entity
        that holds that URL: another URL on the same host is a value of its
        own."""
        low = value.lower()
        keys = entities.forms.get(low) or (
            entities.forms.get(_host_of(low)) if category in ("domain", "ip", "host") else None)
        if keys and len(keys) == 1:
            _repeat(entities[next(iter(keys))], [node_id])
        return bool(keys)

    for node in nodes:
        if not isinstance(node, dict) or node.get("status") in ("superseded", "withdrawn"):
            continue
        if node.get("kind") == "observation":
            continue          # a reading (the system baseline) names no indicator
        prose_usable = _statement_is_usable(node)
        statement = _normalize_statement(str(node.get("statement") or ""))
        node_id = str(node.get("id") or "")
        host = str(node.get("host") or "")
        call_ids = [c for c in (node.get("input_call_ids") or []) if isinstance(c, int)]
        src = node.get("source_finding_call_id")
        if isinstance(src, int):
            call_ids = [src] + call_ids
        conf = _confidence_for(node.get("confidence"))

        typed = rows_of(node)
        # A value the analyst typed and the check refused for presence is
        # still typed: the prose never re-types it from the verbs around it.
        typed_values = _typed_value_forms(typed + [
            d for d in node.get("indicators_dropped") or []
            if isinstance(d, dict) and d.get("refusal") == "presence"])
        # Typed rows refused at record time: listed as not exported, never
        # as an indicator.
        for d in (node.get("indicators_dropped") or []) if node.get("kind") in ("claim", "conclusion") else []:
            if isinstance(d, dict) and d.get("value"):
                refused.append({"value": str(d["value"]), "category": str(d.get("type") or ""),
                                "reason": str(d.get("reason") or ""),
                                "refusal": str(d.get("refusal") or ""),
                                "suggested": str(d.get("suggested") or ""),
                                "side": str(d.get("side") or ""),
                                "claim_ids": [node_id] if node_id else [],
                                "finding_call_ids": [src] if isinstance(src, int) else [],
                                "hosts": [host] if host else [],
                                "confidence": str(node.get("confidence") or "").upper()})
        if sighted and node.get("kind") == "recommendation":
            # A step names values; its verbs never make one attacker
            # infrastructure. Placed by its sightings below.
            for category, value in _candidates(statement, tool_terms):
                if _suppressed(category, value) or value.lower() in typed_values \
                        or repeats(category, value, node_id):
                    continue
                place(Ioc(category=category, value=value, role=THIRD_PARTY, confidence=conf,
                          explanation="named in a recorded step", why=["named in a recorded step"],
                          claim_ids=[node_id] if node_id else [], hosts=[host] if host else [],
                          side="", use=["review"], source="prose", role_label=_NAMED_NO_ROLE))
            continue
        if not prose_usable:
            continue
        cands = [(c, v) for c, v in _candidates(statement, tool_terms)
                 if not _suppressed(c, v) and v.lower() not in typed_values
                 and _host_of(v) not in typed_values
                 and not (c == "file" and v.lower() in tool_terms
                          and any(_carries(t.rsplit("/", 1)[-1], v.lower()) for t in typed_values))
                 and (frame != "subject" or c in ("email", "hash", "account", "ip", "domain", "url"))]
        cands = [(c, v) for c, v in cands if not repeats(c, v, node_id)]
        siblings = [v for _c, v in cands]
        for category, value in cands:
            probe = _host_of(value) if category in ("domain", "email", "url") else value
            own = lookup(assets, probe, category if category in ("ip", "host", "account") else "")
            # A value an Environment range or domain covers (no entry of its
            # own) is placed as the owner's only where the finding's verbs
            # put the attacker on it, then marked used by the attacker (the
            # rule reside applies to a typed row); covered and nothing more,
            # it is listed as it would be without the row.
            cover = own if own and own.get("type") in ("net", "domain_member") else None
            if own and not cover:
                role = COMPROMISED_HOST if category == "host" and frame == "incident" else (
                    SUBJECT_IDENTIFIER if frame == "subject" else AFFECTED_ASSET)
                place(Ioc(category=category, value=value, role=role, confidence=conf,
                          explanation=("system the brief lists, named in the finding" if frame == "neutral"
                                       else "own asset named in the finding"), why=["own asset"],
                          claim_ids=[node_id] if node_id else [], call_ids=call_ids[:12],
                          hosts=[own.get("host") or host] if (own.get("host") or host) else [],
                          side=own_side, use=["identify"] if frame == "subject" else ["scope"],
                          source="prose"))
                continue
            if frame == "neutral":
                # No owner named, so no side to read verbs for: a value of
                # the kinds a reader acts on is listed for review, its side
                # undetermined (the subject frame's kinds: no case file
                # name or tool word).
                if category in ("email", "hash", "account", "ip", "domain", "url"):
                    place(Ioc(category=category, value=value, role=UNDETERMINED, confidence=conf,
                              explanation="named in the finding", why=["named in the finding"],
                              claim_ids=[node_id] if node_id else [], call_ids=call_ids[:12],
                              hosts=[host] if host else [], side=UNDETERMINED, use=["review"], source="prose"))
                continue
            if frame == "subject":
                # no attacker side to read verbs for: an account on the device
                # is the subject's, anything else names a third party
                role = SUBJECT_IDENTIFIER if category == "account" else THIRD_PARTY
                place(Ioc(category=category, value=value, role=role, confidence=conf,
                          explanation="named in the finding", why=["named in the finding"],
                          claim_ids=[node_id] if node_id else [], call_ids=call_ids[:12],
                          hosts=[host] if host else [],
                          side="subject" if category == "account" else "third_party",
                          use=["review"], source="prose"))
                continue
            role, why = _role_for(value, category, _window(statement, value), tool_terms)
            if not role:
                continue
            if cover:
                from core.own_assets import binding_text
                place(Ioc(category=category, value=value,
                          role=COMPROMISED_HOST if category == "host" else AFFECTED_ASSET, confidence=conf,
                          explanation=(f"{_explain(value, statement, role, why, siblings)}; "
                                       + ("inside " if cover["type"] == "net" else "")
                                       + f"{binding_text(cover)}: the owner's, used by the attacker"),
                          why=["own asset", "used by the attacker", *why],
                          claim_ids=[node_id] if node_id else [], call_ids=call_ids[:12],
                          hosts=[host] if host else [], side=own_side,
                          use=use_for(frame, own_side, category, value, compromised=True),
                          source="prose", compromised=True))
                continue
            place(Ioc(category=category, value=value, role=role, confidence=conf,
                      explanation=_explain(value, statement, role, why, siblings),
                      why=why, claim_ids=[node_id] if node_id else [], call_ids=call_ids[:12],
                      hosts=[host] if host else [], side="attacker",
                      use=["review"], source="prose"))

    # "Jane" and "Jane.Doe" are one principal seen two ways; the fuller
    # form wins and the fragment is folded into it.
    for bucket in (actionable, review, affected):
        for key in list(bucket):
            cat, low = key
            if cat != "account" or key not in bucket:
                continue
            fuller = next((k for k in bucket if k[0] == "account" and k[1] != low
                           and k[1].startswith((low + ".", low + "_", low + "-"))), None)
            if fuller:
                _fold(bucket[fuller], bucket[key])
                del bucket[key]

    # A value typed in one belief and written in another's prose is one
    # indicator: the prose sighting joins the typed row instead of asking
    # for a review of its own.
    for key in list(review):
        target = actionable.get(key) or affected.get(key)
        if target is not None and target.source == "typed":
            _repeat(target, review.pop(key).claim_ids)
        elif target is not None:
            _fold(target, review.pop(key))
    context: dict[tuple[str, str], Ioc] = {}
    refused_presence: list[dict[str, Any]] = []
    if sighted:
        refused_presence = [r for r in refused if r.get("refusal") == "presence"]
        refused = _place_by_sightings(case_dir, actionable, review, affected, context, refused, frame, use_for)
        # A refused value a later call shows is listed: the advisory names
        # only the ones still in no list but context.
        refused_presence = [r for r in refused_presence
                            if not any((r.get("category") or "", str(r.get("value") or "").lower()) in b
                                       for b in (actionable, review, affected))]
    not_exported = _not_exported(refused, actionable, affected, review)
    iocs = sorted(actionable.values(), key=_sort_key)
    review_rows = sorted(review.values(), key=_sort_key)
    affected_rows = sorted(affected.values(), key=_sort_key)
    by_role: dict[str, list[dict[str, Any]]] = {}
    for ioc in iocs:
        bucket = by_role.setdefault(ioc.role, [])
        if len(bucket) < MAX_PER_CATEGORY:
            bucket.append(ioc.to_dict())
    by_use: dict[str, int] = {}
    for ioc in iocs:
        for u in ioc.use:
            by_use[u] = by_use.get(u, 0) + 1
    # An incident the evidence established under a brief naming no owner:
    # what it rests on, and which of those beliefs stand now.
    from core.indicators import evidence_frame_basis
    frame_basis = evidence_frame_basis(case_dir, nodes) if frame == "incident" else None
    return {
        "schema_version": SCHEMA_VERSION,
        "frame": frame,
        **({"frame_basis": frame_basis} if frame_basis else {}),
        "own_asset_basis": "evidence links, graph hosts, brief tables, appositions" + _baseline_basis(case_dir, assets)
        + (", the case brief's Environment table" if any(
            "brief_environment" in e.get("sources", []) for e in assets["values"].values()) else ""),
        "own_hosts": list(assets.get("hosts") or []),
        "counts": {r: len(v) for r, v in by_role.items()},
        "by_use": by_use,
        "total": len(iocs),
        "review_total": len(review_rows),
        "affected_total": len(affected_rows),
        "beliefs_considered": len(nodes),
        "by_role": by_role,
        "iocs": [i.to_dict() for i in iocs],
        "review": [i.to_dict() for i in review_rows],
        "not_exported": not_exported,
        "not_exported_total": len(not_exported),
        "affected_assets": [i.to_dict() for i in affected_rows],
        "context": [i.to_dict() for i in sorted(context.values(), key=_sort_key)],
        "context_total": len(context),
        "refused_presence": refused_presence,
        "sighted": sighted,
        "shared_infrastructure": _shared_note(),
        "tld_list_missing": tld_list_missing(),
    }


_ROLE_TITLES = {
    ATTACKER_TOOL: "Attacker tooling",
    ATTACKER_INFRA: "Attacker infrastructure",
    ATTACKER_HOST: "Attacker hostnames",
    ATTACKER_ACCOUNT: "Accounts used or created by the attacker",
    ATTACKER_FILE: "Malicious / dropped files",
    PATTERN: "Signatures and patterns",
    COMPROMISED_HOST: "Hosts implicated in attacker activity",
    AFFECTED_ASSET: "The owner's own assets named in the findings",
    SUBJECT_IDENTIFIER: "Identifiers of the person under investigation",
    THIRD_PARTY: "Third-party identifiers",
    UNDETERMINED: "Values seen, side undetermined",
}

# The printed role labels (ATLAS_IOC_ROLES): what the responder reads in
# a row's role cell.
_PRINTED_ROLE = {
    ATTACKER_INFRA: "attacker infrastructure", ATTACKER_HOST: "attacker infrastructure",
    ATTACKER_TOOL: "attacker tool or file", ATTACKER_FILE: "attacker tool or file",
    PATTERN: "attacker tool or file", ATTACKER_ACCOUNT: "attacker account",
    COMPROMISED_HOST: "victim asset", AFFECTED_ASSET: "victim asset",
    THIRD_PARTY: "third-party service", SUBJECT_IDENTIFIER: "subject identifier",
    UNDETERMINED: "undetermined",
}

_USE_TITLES = {
    "block": "Block at the perimeter",
    "contain": "Contain: disable or isolate",
    "hunt": "Hunt across the estate",
    "request": "Request from the provider, through counsel or law enforcement: preservation, takedown or legal process",
    "identify": "Identify",
    "scope": "Scope: the owner's own assets the activity touched",
    "review": "Review before use",
}
_USE_ORDER = ("block", "contain", "hunt", "request", "identify", "scope")
def _side_stated(row: dict[str, Any], node: dict[str, Any]) -> bool:
    """Whether a typed side stands without an owner to side with: the row
    keeps the moment the attacker acted (attacker_from, kept only when an
    output shows it), or its finding holds LIKELY or above after its
    evaluation."""
    return bool(row.get("attacker_from")) or str(node.get("confidence") or "").upper() in ("CONFIRMED", "LIKELY")


def _affected_title(frame: str) -> str:
    return {"subject": "Subject and third-party identifiers",
            "neutral": "Systems named in the brief"}.get(frame, "Affected assets")


_FRAME_LINES = {
    "incident": "Frame: incident on the owner's systems. Attacker rows are block and hunt items; the owner's own assets are listed under Scope, never as block items.",
    "subject": "Frame: examination of the device of the person under investigation. There is no attacker side to block; the rows are the case's key identifiers, and provider-held resources carry a preservation request.",
    "neutral": "Frame: neutral. The brief names no system owner: the rows are what the evidence shows, sided only where a finding's own basis states the side; values named without a side are listed for review.",
}

def frame_line_key(catalog: dict[str, Any]) -> str:
    """The report_i18n key of a catalog's frame line: by its frame, and for
    an incident the evidence established under a brief naming no owner
    (``frame_basis``) by whether a belief of that basis still stands. The
    indicator file and the report's Indicators section both ask here."""
    frame = str(catalog.get("frame") or "")
    basis = catalog.get("frame_basis")
    if frame == "incident" and basis:
        return "ind_frame_evidence" if basis.get("standing") else "ind_frame_evidence_lapsed"
    return {"subject": "ind_frame_subject", "neutral": "ind_frame_neutral"}.get(frame, "ind_frame_incident")


def frame_line(catalog: dict[str, Any], language: str = "en") -> str:
    """A catalog's frame line in ``language``. A line of the evidence
    frame names its basis by the report's finding references: the beliefs
    that stand, or every listed one once none does."""
    from core.report_i18n import t
    basis = catalog.get("frame_basis") or {}
    return t(frame_line_key(catalog), language).replace(
        "{claims}", ", ".join(basis.get("standing") or basis.get("claims") or []))


def _file_frame_line(catalog: dict[str, Any]) -> str:
    """The indicator file's frame line: its own wording for a frame the
    brief states (the ownership advice is a line of its own there), the
    shared line for one the evidence established."""
    if catalog.get("frame_basis"):
        return frame_line(catalog)
    return _FRAME_LINES.get(catalog.get("frame") or "incident", _FRAME_LINES["incident"])


# The deliverable groups by what a responder searches on — a hostname is a
# hostname whether the machine was the attacker's or a victim's; the role
# and the explanation carry that distinction inside the line.
GROUP_ORDER: list[tuple[str, str]] = [
    ("tools", "Tools"),
    ("account", "Usernames"),
    ("host", "Hostnames"),
    ("domain", "Domains"),
    ("ip", "IP addresses"),
    ("file", "Files"),
    ("hash", "Hashes"),
    ("pattern", "Patterns"),
]


def group_for(ioc: dict[str, Any]) -> str:
    """Which heading an indicator belongs under."""
    if ioc.get("role") == ATTACKER_TOOL:
        return "tools"
    category = str(ioc.get("category") or "")
    if category in ("domain", "email", "url"):
        return "domain"
    return category if category in dict(GROUP_ORDER) else "file"


def grouped(catalog: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
    """``[(heading, rows)]`` in deliverable order, empty groups dropped;
    the affected assets and the review rows follow as groups of their own."""
    buckets: dict[str, list[dict[str, Any]]] = {}
    for ioc in catalog.get("iocs") or []:
        buckets.setdefault(group_for(ioc), []).append(ioc)
    out = [(title, buckets[key]) for key, title in GROUP_ORDER if buckets.get(key)]
    if catalog.get("affected_assets"):
        out.append((_affected_title(str(catalog.get("frame") or "")), list(catalog["affected_assets"])))
    if catalog.get("review"):
        out.append(("Review before use", list(catalog["review"])))
    if catalog.get("context"):
        out.append(("Named, not seen in this evidence", list(catalog["context"])))
    return out


def _table(rows: list[dict[str, Any]], columns: list[tuple[str, str]]) -> list[str]:
    lines = ["| " + " | ".join(h for h, _k in columns) + " |",
             "|" + "|".join("---" for _ in columns) + "|"]
    for r in rows:
        cells = []
        for _h, k in columns:
            v = r.get(k)
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v)
            cells.append(str(v or "").replace("|", "\\|"))
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def _not_exported_lines(catalog: dict[str, Any]) -> list[str]:
    """The rows typed for a finding but refused when it was recorded: in no
    list above and never in the CSV, listed so the reader knows of them."""
    rows = catalog.get("not_exported") or []
    if not rows:
        return []
    return (["## Not exported", "",
             "Named by the analyst for a finding but refused when it was recorded (malformed, "
             "or not shown by the calls the finding cites): in no list above and never in the "
             "CSV.", ""]
            + _table(rows, [("Value", "value"), ("Type", "category"),
                            ("Why it was refused", "reason"), ("Finding", "claim_ids")]) + [""])


def _seen_cell(row: dict[str, Any]) -> str:
    """Where a row was seen: per sighting the host, the span and the call
    ("CORP-WS05 2031-03-01 08:12 to 2031-03-09 17:40 (call 412, 37 rows)"),
    marked when the finding did not cite the call or no host stands behind
    it."""
    bits = []
    for x in row.get("sightings") or []:
        where = str(x.get("host") or "host unresolved")
        span = str(x.get("first") or "")[:16]
        if span and x.get("last") and str(x["last"])[:16] != span:
            span += f" to {str(x['last'])[:16]}"
        call = f"call {x.get('call')}" + (f", {x['rows']} row{'s' if x['rows'] != 1 else ''}" if x.get("rows") else "")
        notes = ([] if x.get("located") else ["location unresolved"]) + ([] if x.get("cited") else ["not cited"])
        if x.get("via"):
            notes.append("its input is shown by call " + ", ".join(str(c) for c in x["via"]))
        bits.append(" ".join(b for b in (where, span) if b) + f" ({call}"
                    + ("; " + ", ".join(notes) if notes else "") + ")")
    return "; ".join(bits)


def _role_cell(row: dict[str, Any]) -> str:
    """The role as stated (or the label for a value without one), with the
    published shared-infrastructure mark and what it means for a block."""
    from core.indicators import roles_on
    if row.get("dispute"):
        # Whatever label its sightings gave it: who stated which side.
        role = "side disputed (" + ", ".join(f"{c} {s}".strip() for c, s in row["dispute"]) + ")"
    elif row.get("role_label") in (_NAMED_NO_ROLE, _PROSE_NO_ROLE):
        role = "not stated" if roles_on() and row.get("role_label") == _PROSE_NO_ROLE else row.get("role_label")
    elif roles_on() and str(row.get("role") or "") in _PRINTED_ROLE:
        role = _PRINTED_ROLE[str(row["role"])]
    else:
        role = _ROLE_TITLES.get(str(row.get("role") or ""), str(row.get("role") or "")).lower()
    if row.get("at"):
        role += f" at {row['at']}"
    if not row.get("mark"):
        return role
    hint = {"shared_edge": "; block the name, not the address",
            "vendor_service": "; a tenant's name on the service is the item, never the service"}.get(
        str(row.get("mark_kind") or ""), "")
    return f"{row['mark']}, role as stated: {role}{hint}"


_DIGEST_NAMES = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
_EXPORTED = ("cited", "same_host", "elsewhere")
_NO_USE_TITLE = "Seen in this evidence, no use stated (review before use)"


def _value_cell(row: dict[str, Any]) -> str:
    """The value, and for a hash the other digests of the same file."""
    digests = row.get("digests") or []
    if not digests:
        return str(row.get("value") or "")
    return (f"{row.get('value')} (same file: "
            + ", ".join(f"{_DIGEST_NAMES.get(len(d), 'digest')} {d}" for d in digests) + ")")


def _affected_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The affected table's rows: the note of a row the attacker used
    stands beside what its finding says, with the uses it has beyond
    scope (the table has no use column)."""
    out = []
    for r in rows:
        more = [u for u in r.get("use") or [] if u in ("contain", "hunt")]
        out.append({**r, "_note": "; ".join(dict.fromkeys(
            str(x) for x in (r.get("explanation"), r.get("note"), "also " + " and ".join(more) if more else "")
            if x))})
    return out


def sighted_lists(catalog: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The lists of the sighted deliverable, read once for the indicator
    file and for the report's Indicators section: ``seen`` (actionable rows
    a located sighting stands behind), ``review_typed`` (typed, seen
    elsewhere or unlocated, a use put to review), ``third_party`` and
    ``no_use`` (seen typed rows with no use: stated for a third party, or
    with no side standing: undetermined, disputed, a never-block address),
    ``named`` (named in findings, no role), ``unchecked``, ``scope`` (the
    exported rows with the scope use, the affected assets among them) and
    ``disputed``."""
    iocs, review = list(catalog.get("iocs") or []), list(catalog.get("review") or [])
    affected = list(catalog.get("affected_assets") or [])
    seen = [r for r in iocs if r.get("standing") in _EXPORTED]
    review_typed = [r for r in iocs + review
                    if r.get("source") == "typed" and r.get("standing") in ("elsewhere", "unlocated")
                    and "review" in (r.get("use") or [])]
    unused = [r for r in seen if r.get("use") == ["review"] and r.get("source") == "typed"
              and r not in review_typed]
    return {
        "seen": seen, "review_typed": review_typed,
        "third_party": [r for r in unused if r.get("side") == "third_party"],
        "no_use": [r for r in unused if r.get("side") != "third_party"],
        "named": [r for r in review if r.get("source") == "prose" and r.get("standing") not in ("unchecked", "")],
        "unchecked": [r for r in iocs + review if r.get("standing") == "unchecked"],
        "scope": [r for r in seen + affected
                  if "scope" in (r.get("use") or []) and r.get("standing") in _EXPORTED],
        "disputed": [r for r in iocs + review + affected if r.get("dispute")],
    }


def _sighted_markdown(catalog: dict[str, Any], case_id: str) -> str:
    """The sighted catalogue's deliverable (ATLAS_IOC_SIGHTED_CATALOG): what
    this evidence shows, by use, each row with where it was seen; then what
    is seen elsewhere or unlocated, what was named without a stated role,
    what was named but not seen (context, never exported), what is not yet
    checked, and what was refused as malformed."""
    frame = catalog.get("frame") or "incident"
    affected = list(catalog.get("affected_assets") or [])
    context = list(catalog.get("context") or [])
    shared = catalog.get("shared_infrastructure") or {}
    lines = [f"# Indicators - {case_id}".rstrip(" -"), "",
             _file_frame_line(catalog),
             f"Own-asset basis: {catalog.get('own_asset_basis') or 'none'}.",
             ("Shared-infrastructure lists: missing (restore share/.common/shared_infrastructure.json from "
              "the repository); shared edges and vendor services are not marked." if shared.get("missing")
              else f"Shared-infrastructure lists: {shared.get('path')}, built {str(shared.get('built') or '')[:10]}."),
             "Verify ownership before deploying a block item.", ""]
    if catalog.get("tld_list_missing"):
        lines += ["Warning: the top-level domain list is missing, so domain and email rows could not be "
                  "checked (restore share/.common/tlds.txt from the repository).", ""]
    lists = sighted_lists(catalog)
    seen_here, unchecked, review_typed, named = (lists[k] for k in ("seen", "unchecked", "review_typed", "named"))
    by_use = {u: sum(1 for r in seen_here if u in (r.get("use") or [])) for u in ("block", "hunt")}
    by_use["scope"] = len(lists["scope"])
    by_brief = sum(1 for r in context if "brief" in (r.get("named_by") or []))
    lines += [f"{len(seen_here)} indicators seen in this evidence ({by_use['block']} block, {by_use['hunt']} hunt, "
              f"{by_use['scope']} scope); {len(review_typed)} seen elsewhere or unlocated (review); "
              f"{len(named)} named in findings without a stated role; {len(context)} named but not seen"
              + (f" ({by_brief} by the brief)" if by_brief else "") + f"; {len(unchecked)} unchecked.", ""]
    cols = [("Value", "value"), ("Type", "category"), ("Role", "_role"), ("Seen", "_seen"), ("Finding", "claim_ids")]

    def table(rows):
        return _table([{**r, "value": _value_cell(r), "_role": _role_cell(r), "_seen": _seen_cell(r)}
                       for r in rows], cols)
    titles = {"block": "Block at the perimeter and resolver (attacker infrastructure seen in this evidence, "
                       "cited or on the finding's host)"}
    for use in _USE_ORDER:
        rows = [r for r in seen_here if use in (r.get("use") or [])]
        if rows:
            lines += [f"## {titles.get(use, _USE_TITLES[use])}", ""] + table(rows) + [""]
    if review_typed:
        lines += ["## Seen elsewhere in this evidence or location unresolved (typed; review before use)", ""]
        lines += table(review_typed) + [""]
    if lists["third_party"]:
        lines += ["## Third-party services named in the findings (monitor; never a block item)", ""]
        lines += table(lists["third_party"]) + [""]
    if lists["no_use"]:
        lines += [f"## {_NO_USE_TITLE}", ""] + table(lists["no_use"]) + [""]
    if affected:
        lines += [f"## {_affected_title(frame)}", ""]
        lines += _table(_affected_rows(affected), [("Value", "value"), ("Type", "category"), ("Host", "hosts"),
                                                   ("Note", "_note"), ("Finding", "claim_ids")]) + [""]
    if named:
        lines += ["## Named in findings, role not stated (seen; review before use)", ""] + table(named) + [""]
    if context:
        lines += ["## Named but not seen in this evidence (context; never exported)", ""]
        lines += _table([{**r, "_by": ", ".join((r.get("named_by") or []) + list(r.get("claim_ids") or [])),
                          "_note": r.get("mark") or r.get("explanation") or ""} for r in context],
                        [("Value", "value"), ("Type", "category"), ("Named by", "_by"), ("Searched", "search_status"),
                         ("Note", "_note")]) + [""]
    if unchecked:
        lines += ["## Sighting unchecked (recorded before this version; checked at report time)", ""]
        lines += table(unchecked) + [""]
    return "\n".join(lines + _not_exported_lines(catalog))


def render_markdown(catalog: dict[str, Any], *, case_id: str = "") -> str:
    """The deliverable: a list a responder can act on, with provenance."""
    if catalog.get("sighted"):
        return _sighted_markdown(catalog, case_id)
    frame = catalog.get("frame") or "incident"
    lines = [f"# Indicators — {case_id}".rstrip(), "",
             _file_frame_line(catalog),
             f"Own-asset basis: {catalog.get('own_asset_basis') or 'none'}.",
             "Verify ownership before deploying a block item.", ""]
    iocs = catalog.get("iocs") or []
    review = catalog.get("review") or []
    affected = catalog.get("affected_assets") or []
    if catalog.get("tld_list_missing"):
        lines += ["Warning: the top-level domain list is missing, so domain and email rows could not be "
                  "checked (restore share/.common/tlds.txt from the repository).", ""]
    if not (iocs or review or affected):
        lines += ["No indicators were attributed to attacker activity.", "",
                  "This is a statement about the recorded beliefs, not about "
                  "the evidence: indicators are derived only from findings "
                  "the investigation actually recorded.", ""]
        return "\n".join(lines + _not_exported_lines(catalog))
    lines += [f"{len(iocs)} typed indicator(s), {len(affected)} own asset(s) and "
              f"{len(review)} prose-derived candidate(s) from "
              f"{catalog.get('beliefs_considered', 0)} recorded belief(s). Every row cites the "
              "claim it came from; nothing here is inferred from raw tool output.", ""]
    cols = [("Value", "value"), ("Type", "category"), ("Side", "side"), ("Confidence", "confidence"),
            ("First seen", "first_seen"), ("Last seen", "last_seen"), ("Host", "hosts"),
            ("Finding", "claim_ids")]
    if frame == "subject":
        # the sides apart: the subject's own identifiers, the people the
        # material names, third parties; then what a provider holds
        for title, sides in (("Identifiers of the person under investigation", ("subject",)),
                             ("Victims and named targets", ("victim",)),
                             ("Third parties and other devices", ("third_party", "attacker"))):
            rows = [r for r in iocs if r.get("side") in sides]
            if rows:
                lines += [f"## {title}", ""] + _table(rows, cols) + [""]
        rows = [r for r in iocs if "request" in (r.get("use") or [])]
        if rows:
            lines += [f"## {_USE_TITLES['request']}", ""] + _table(rows, cols) + [""]
        rows = [r for r in iocs if "hunt" in (r.get("use") or [])]
        if rows:
            lines += [f"## {_USE_TITLES['hunt']}", ""] + _table(rows, cols) + [""]
    else:
        for use in _USE_ORDER:
            rows = [r for r in iocs if use in (r.get("use") or [])]
            if rows:
                lines += [f"## {_USE_TITLES[use]}", ""] + _table(rows, cols) + [""]
        unused = [r for r in iocs if r.get("use") == ["review"] and r.get("source") == "typed"]
        third = [r for r in unused if r.get("side") == "third_party"]
        if third:
            lines += ["## Third-party identifiers", "",
                      "Stated by the analyst for a party that is neither the attacker nor the owner.", ""]
            lines += _table(third, cols) + [""]
        unstated = [r for r in unused if r.get("side") != "third_party"]
        if unstated:
            lines += [f"## {_NO_USE_TITLE}", ""] + _table(unstated, cols) + [""]
    if affected:
        lines += [f"## {_affected_title(frame)}", ""]
        lines += _table(_affected_rows(affected), [("Value", "value"), ("Type", "category"), ("Host", "hosts"),
                                                   ("Note", "_note"), ("Finding", "claim_ids")]) + [""]
    if review:
        lines += [f"## {_USE_TITLES['review']}", "",
                  "Parsed from the wording of a belief, not stated by the analyst: confirm "
                  "each value against its finding before it enters a block list or a hunt.", ""]
        lines += _table(review, [("Value", "value"), ("Type", "category"), ("What the belief says", "explanation"),
                                 ("Finding", "claim_ids")]) + [""]
    return "\n".join(lines + _not_exported_lines(catalog))


def _csv_safe(value: str) -> str:
    """A cell that would open as a formula in a spreadsheet gets a leading
    quote, so an indicator such as a crafted pattern stays text."""
    from core.csv_safe import csv_safe
    return csv_safe(value)


def render_csv(catalog: dict[str, Any], case_dir: str | os.PathLike | None = None) -> str:
    """The same rows as a flat file for a SIEM or block-list import, the
    use column first so an import can filter on it."""
    import csv
    import io
    try:
        from core.finding_index import f_id_for
    except Exception:  # noqa: BLE001
        f_id_for = None
    out = io.StringIO()
    w = csv.writer(out)
    sighted = bool(catalog.get("sighted"))
    w.writerow(["use", "side", "type", "value", "role", "confidence", "host", "first_seen",
                "last_seen", "source", "finding_ids", "claim_ids", "call_ids"]
               + (["standing", "sightings", "mark"] if sighted else []))
    for rows in (catalog.get("iocs") or [], catalog.get("affected_assets") or [],
                 catalog.get("review") or []):
        for r in rows:
            # The sighted catalogue exports only rows a located sighting
            # stands behind: never context, never an unchecked row.
            if sighted and r.get("standing") not in ("cited", "same_host", "elsewhere"):
                continue
            fids = []
            if f_id_for and case_dir is not None:
                for cid in r.get("claim_ids") or []:
                    try:
                        fid = f_id_for(case_dir, cid)
                    except Exception:  # noqa: BLE001
                        fid = None
                    if fid:
                        fids.append(fid)
            # One line per digest of a file: an import matches the
            # algorithm it holds, each with the row's use, side and role.
            for value in [r.get("value") or "", *(r.get("digests") or [])]:
                w.writerow([" ".join(r.get("use") or ["review"]), r.get("side") or "", r.get("category") or "",
                            _csv_safe(value), r.get("role") or "", r.get("confidence") or "",
                            " ".join(r.get("hosts") or []), r.get("first_seen") or "", r.get("last_seen") or "",
                            r.get("source") or "", " ".join(fids), " ".join(r.get("claim_ids") or []),
                            " ".join(str(c) for c in (r.get("call_ids") or []))]
                           + ([r.get("standing") or "",
                               " ".join(str(x.get("call")) for x in r.get("sightings") or [] if x.get("located")),
                               r.get("mark") or ""] if sighted else []))
    return out.getvalue()


def write_indicator_files(case_dir: str | os.PathLike) -> dict[str, Any]:
    """Write ``reports/<CASE_ID>_iocs.md`` and ``.csv``; return their paths
    and the counts. Never raises: a broken indicator list must not cost the
    case its report."""
    try:
        from core.paths import detect_case_id, assert_output_safe

        case_id = detect_case_id(case_dir) or "case"
        reports = Path(case_dir) / "reports"
        md_path, csv_path = reports / f"{case_id}_iocs.md", reports / f"{case_id}_iocs.csv"
        for path in (md_path, csv_path):
            assert_output_safe(str(path))
        reports.mkdir(parents=True, exist_ok=True)
        try:
            from core.indicators import refresh_sightings
            refresh_sightings(case_dir, per_turn=None)
        except Exception:  # noqa: BLE001
            pass
        catalog = build_catalog(case_dir)
        md_path.write_text(render_markdown(catalog, case_id=case_id), encoding="utf-8")
        csv_path.write_text(render_csv(catalog, case_dir), encoding="utf-8")
        return {"markdown": str(md_path), "csv": str(csv_path), "total": catalog.get("total") or 0,
                "review_total": catalog.get("review_total") or 0,
                "affected_total": catalog.get("affected_total") or 0, "frame": catalog.get("frame"),
                "not_exported_total": catalog.get("not_exported_total") or 0,
                "by_use": catalog.get("by_use") or {}}
    except Exception:  # noqa: BLE001
        return {}


def write_ioc_report(case_dir: str | os.PathLike) -> str:
    """Write ``reports/<CASE_ID>_iocs.md`` and return its path ("" on failure).

    The IOC list is a deliverable of its own: a responder pastes it into a
    block list or a SIEM query, which is not something they should have to
    reconstruct from the narrative report by hand. Never raises — a broken
    indicator list must not be able to cost the case its report.
    """
    return str((write_indicator_files(case_dir) or {}).get("markdown") or "")


# ── keeping the lexicon alive ────────────────────────────────────────────

# What a run has to have shown before a name is worth remembering. A tool
# flagged *only* because it was already in the lexicon teaches nothing — it
# would just feed the lexicon its own output until it drifted.
_LEXICON_EVIDENCE = ("malicious characterisation", "non-standard location")


def capture_adversary_tools(case_dir: str | os.PathLike,
                            case_id: str = "") -> list[str]:
    """Write back tool names this run discovered *by behaviour*.

    This is the routine that keeps the lexicon from becoming an abandoned
    encyclopedia: it is deterministic, needs no LLM, no reviewer and no user
    interaction, and runs on every completed investigation. Nothing here is
    case-specific — only the name and the reason it is known adversary
    tooling cross the boundary into the Brain.

    Returns the note paths written. Never raises.
    """
    written: list[str] = []
    try:
        from core.brain import store as _store, frontmatter as _fm

        root = _store.brain_root()
        if not root.is_dir():
            return []
        known = adversary_tool_terms()
        catalog = build_catalog(case_dir)
        case_id = case_id or str(Path(case_dir).name)
        now = _dt.datetime.now(_dt.timezone.utc)
        stamp = now.strftime("%Y-%m-%d %H:%M UTC")

        rows = list(catalog.get("iocs") or []) + list(catalog.get("review") or [])
        if catalog.get("sighted"):
            # Only what this evidence shows teaches the lexicon: located
            # typed rows and sighted named values (their prose role).
            rows = [r for r in rows
                    if (r.get("source") == "typed" and r.get("standing") in ("cited", "same_host", "elsewhere"))
                    or (r.get("source") == "prose" and r.get("sightings"))]
        for ioc in rows:
            if ATTACKER_TOOL not in (ioc.get("role"), ioc.get("prose_role")):
                continue
            name = str(ioc.get("value") or "").strip().lower()
            base = name.rsplit(".", 1)[0] if "." in name else name
            if not (2 < len(name) < 64):
                continue
            # Behaviour has to be the reason, on both paths below. A name
            # flagged only because the lexicon already knew it would just be
            # the lexicon citing itself.
            if not any(w in _LEXICON_EVIDENCE for w in ioc.get("why") or []):
                continue

            dest = root / "wiki" / "tools"
            dest.mkdir(parents=True, exist_ok=True)
            path = dest / f"adversary-tool-{_store.slugify(base)}.md"
            if not path.exists() and (
                    any(t in name for t in known) or base in _DUAL_USE_TERMS):
                continue     # ordinary software, or the seed already has it
            if path.exists():
                # Seen again in another case — corroboration is the whole
                # value of the record, so add the sighting and move on.
                meta, body, _w = _fm.parse(
                    path.read_text(encoding="utf-8", errors="replace"))
                cases = list((meta.get("entities") or {}).get("cases") or [])
                if case_id in cases:
                    continue
                cases.append(case_id)
                meta.setdefault("entities", {})["cases"] = cases
                meta["updated"] = stamp
                path.write_text(_fm.serialize(meta, body), encoding="utf-8")
                written.append(str(path))
                continue

            reasons = ", ".join(w for w in (ioc.get("why") or [])
                                if w in _LEXICON_EVIDENCE)
            meta = {
                "title": f"Adversary tooling: {base}",
                "type": "adversary_tool",
                "created": stamp,
                "updated": stamp,
                "status": "active",
                "source_classification": "internal",
                "confidence": "medium",
                "tags": ["adversary-tool", "ioc-lexicon"],
                "related": [],
                "source": {"type": "agent_run", "url": "",
                           "description": f"Behaviour-flagged during {case_id}"},
                "entities": {"cases": [case_id], "tools": [base],
                             "techniques": [], "actors": [], "cves": []},
            }
            body = (
                f"`{base}` was flagged as adversary tooling by behaviour "
                f"({reasons}) rather than by name, so the name is worth "
                f"remembering for future runs.\n\n"
                f"Recorded automatically at run close-out. A name here never "
                f"makes something an indicator on its own — it only raises "
                f"confidence in something behaviour has already flagged. "
                f"Set `status: retired` to drop it from the lexicon.\n"
            )
            path.write_text(_fm.serialize(meta, body), encoding="utf-8")
            written.append(str(path))
    except Exception:  # noqa: BLE001 - the Brain must never break a run
        return written
    return written

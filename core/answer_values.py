"""Typed values an answer asks for, recognised in a belief's own words.

A request part asks for one kind of thing: a date, an address, an account,
a host, a file, a hash, a time zone, an operating system, a name, a count.
This module names those kinds (``TYPES``), reads the kind a part's wording
asks for (``type_for``: the kind word that heads the phrase the part asks
about, from a word table ordered from the most specific word to the least),
recognises values of each kind in prose (``values``), and binds a value to a
part by the clause that carries the part's own qualifying words (``bind``):
"delivery IP is 203.0.113.10; C2 IP is 198.51.100.20" answers a delivery
part and a C2 part each with its own address, and a comma-joined "IP address
203.0.113.30, NIC MAC 02005e000153" gives each part the value nearest its
qualifier. A part that asks for several of a kind (``asks_many``) takes the
values listed together with the one it settles on.

``core.entities.extract`` stays the citation extractor: it returns nothing
for bare hostnames, quoted accounts, date-only values or domains in prose,
which are the forms an answer takes.
"""
from __future__ import annotations

import functools
import ipaddress
import re
from typing import Iterable

from core.ioc_catalog import paired_quotes

TYPES = (
    "datetime", "count", "ip", "mac", "domain", "email", "account", "host", "path", "hash",
    "identifier", "zone", "os", "name", "list", "relation", "yes_no", "narrative",
)
VALUE_TYPES = frozenset(TYPES) - {"relation", "yes_no", "narrative"}

# A part that opens with one of these asks whether something holds.
_YES_NO_OPEN = (r"^(?:whether|is|are|was|were|did|does|has|have|had|can|could|any|ob|ist|sind|war|"
                r"waren|wurde|wurden|gab|gibt|hat|haben)\b")

# The words a part uses to say what kind of thing it asks for, from the
# most specific to the least: "MAC" before "address", "SMTP address" before
# "address", "install date" before "when". A bare "address" names no type.
# Within a row a compound stands before the bare word it starts with, so the
# match covers the whole compound ("mail identities").
_TYPE_WORDS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rx, re.I), kind) for rx, kind in (
        (r"\bmac(?:s|-adress\w*|\s+address(?:es)?)?\b", "mac"),
        (r"\bmail\s+identit\w*|\b(?:smtp|e-?mail|mail|web-?mail)(?:\s+address(?:es)?)?\b|e-?mail-?adress", "email"),
        (r"\bip(?:v[46])?(?:\s+address(?:es)?)?\b|\bip-adress", "ip"),
        (r"\b(?:domains?|urls?|web\s*sites?|sites?|dom[aä]nen?)\b", "domain"),
        (r"\b(?:serial(?:\s+numbers?)?s?|guids?|volume\s+serials?|seriennummern?)\b", "identifier"),
        (r"\b(?:time\s*zones?(?:\s+offset)?|utc\s+offset|zeitzone)\b", "zone"),
        # A date of an installation, a shutdown, a logon or a boot is a date
        # even when the part also names the operating system it belongs to.
        (r"\b(?:install(?:ation)?\s+date|last\s+shutdown|last\s+logon|last\s+boot)\b", "datetime"),
        (r"\b(?:operating\s+systems?|\bos\b|windows\s+version|versions?|builds?|betriebssystem)\b", "os"),
        (r"\b(?:dates?|times?|timestamps?|when|wann|datum|zeitpunkt|window)\b", "datetime"),
        (r"\b(?:how\s+many|how\s+much|count|number\s+of|anzahl|wie\s*viele)\b", "count"),
        (r"\b(?:hash(?:es)?|md5|sha-?1|sha-?256|checksums?|pr[üu]fsummen?)\b", "hash"),
        # a registered owner or organisation is a name typed at setup, not an account
        (r"\bregistered\s+(?:owner|organi[sz]ation)\b|\bowners?\b|\beigent[üu]mer\b", "name"),
        (r"\b(?:accounts?|users?|usernames?|sids?|konto|konten|benutzer|logins?|credentials?|"
         r"zugangsdaten)\b", "account"),
        (r"\b(?:hosts?|host-?names?|computer\s+names?|machines?|rechner|workstations?|servers?)\b", "host"),
        (r"\b(?:files?|paths?|documents?|folders?|director(?:y|ies)|dateien?|pfade?|ordner|"
         r"executables?|binar(?:y|ies)|artefacts?|artifacts?)\b", "path"),
        (r"\b(?:prove|link|connect|correlat\w*|relat\w*|match|tie|beleg\w*|verkn[üu]pf\w*|"
         r"verbind\w*|korrelier\w*)\b", "relation"),
        (_YES_NO_OPEN, "yes_no"),
        (r"\b(?:who|whom|whose|names?|vendors?|famil(?:y|ies)|tools?|vectors?|methods?|"
         r"programs?|process(?:es)?|services?|wer|wessen)\b", "name"),
        (r"\b(?:which|list|all|every|welche[rs]?|liste|alle|histor(?:y|ies)|search(?:es)?|quer(?:y|ies)|"
         r"verlauf|suchanfragen)\b", "list"),
    ))

# The kinds whose recognised value is exact enough to print as the part's
# answer; a name or a list item is shown through its belief's headline.
STRONG_TYPES = frozenset({"datetime", "count", "ip", "mac", "domain", "email", "account", "host",
                          "path", "hash", "identifier", "zone", "os"})

# The words that say the kind rather than which one: not part of a
# qualifier. "install date" keeps "install"; "delivery IP" keeps "delivery".
# Only the generic words of a kind are dropped from a qualifier; a
# sub-kind word (SMTP, web-mail, NNTP, delivery, C2) is what tells sibling
# parts of one kind apart and stays.
_KIND_WORDS = frozenset({
    "mac", "address", "addresses", "adresse", "email", "e-mail", "mail", "mails",
    "ip", "ipv4", "ipv6", "domain", "domains", "url", "urls", "site", "sites",
    "serial", "serials", "guid", "guids", "volume", "zone", "zones", "timezone", "offset",
    "operating", "system", "os", "version", "versions", "build", "builds", "date", "dates",
    "time", "times", "timestamp", "timestamps", "when", "count", "number", "many", "hash",
    "hashes", "md5", "sha1", "sha256", "account", "accounts", "user", "users", "username",
    "usernames", "owner", "owners", "sid", "sids", "host", "hosts", "hostname", "hostnames",
    "computer", "machine", "machines", "server", "servers", "workstation", "workstations",
    "file", "files", "path", "paths", "document",
    "documents", "folder", "folders", "directory", "directories", "name", "names", "who",
    "which", "list", "all", "the", "and", "with", "its", "any", "whether", "what", "type",
})


_STOP = frozenset({
    "the", "and", "of", "to", "in", "on", "at", "is", "was", "were", "are", "for", "with", "by",
    "from", "its", "it", "an", "or", "that", "this", "which", "what", "per", "as", "be", "been",
    "has", "have", "had", "not", "no", "yes", "all", "any", "into", "over", "under", "than",
    "then", "when", "where", "who", "whom", "how", "why", "whether", "via", "during", "before",
    "after", "between", "both", "each", "other", "plus", "if", "so", "up", "out", "off", "down",
    "vs", "own", "about", "against", "whose", "also", "only", "still", "there", "their", "them",
    "they", "he", "she", "we", "you", "one", "two", "de", "der", "die", "das", "und", "oder",
    "ein", "eine", "des", "dem", "den", "mit", "von", "auf", "aus", "bei", "zu", "im", "am",
})


def _tokens(text: str) -> set[str]:
    """Content words, two characters or more (so "C2", "IP" and "DC01"
    count), without the function words of either report language."""
    toks = set(re.findall(r"[a-z0-9][a-z0-9._-]*", str(text or "").casefold()))
    return {t.strip("._-") for t in toks if len(t.strip("._-")) >= 2 and t.strip("._-") not in _STOP}


# An inflection after a stem ("planning", "installation"), with the doubled
# consonant of English spelling allowed.
_INFLECTION_RE = re.compile(r"^[a-z]?(?:ings?|ed|es|s|ers?|est|ations?|ments?|ness|ly|ungen|ung|ierungen|ierung|en|e|n|t)$")


def _same_word(a: str, b: str, core: set[str] | frozenset[str] = frozenset()) -> bool:
    """A qualifier word matches a clause word by stem: "install" matches
    "installed" and "installdate", "delivery" matches "delivered". With
    the part's ``core`` words, a compound whose tail is another word
    ("RegisteredOrganization" for "registered owner") is not the part's
    word unless that tail is one of the part's own; a file's extension
    or a separator after the stem is not a tail."""
    if a == b:
        return True
    if len(a) >= 4 and b.startswith(a):
        rest = re.sub(r"\.[a-z0-9]{1,5}$", "", b[len(a):])
        if _agent_ending(a, rest):
            return False
        if core and rest and rest[0].isalpha() and len(rest) >= 4 and not _INFLECTION_RE.match(rest) \
                and rest not in core and not any(rest.startswith(c) or c.startswith(rest) for c in core if len(c) >= 3):
            return False
        return True
    if len(b) >= 4 and a.startswith(b):
        return not _agent_ending(b, a[len(b):])
    return _same_stem(a, b)


# One inflection a word may carry over its stem, longest first. "er" is not
# among them: the installer is not the install (_agent_ending).
_STEM_SUFFIXES = ("ations", "ation", "ions", "ion", "ings", "ing", "ments", "ment", "ness",
                  "ungen", "ung", "ed", "es", "ly", "en", "s", "e")


# The inflections of a verb: a three-letter stem counts only when both words
# carry one ("wiping", "wiped"); a noun ending ("ration") is no such pair.
_VERB_SUFFIXES = frozenset({"ings", "ing", "ed", "es", "s", "e", "en"})


def _stems(word: str) -> set[tuple[str, str]]:
    """``word`` without each inflection it may carry, one at a time, with
    the inflection taken ("" for the word itself): a doubled final
    consonant is undone and "copies"/"copied" read back to "copy". Every
    one is kept, so "exfiltration" (less "ion") meets "exfiltrated" (less
    "ed")."""
    out = {(word, "")}
    for suffix in _STEM_SUFFIXES:
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            stem = word[:-len(suffix)]
            if len(stem) >= 4 and stem[-1] == stem[-2] and stem[-1] not in "aeiou":
                stem = stem[:-1]
            if suffix in ("es", "ed") and stem.endswith("i"):
                stem = stem[:-1] + "y"
            out.add((stem, suffix))
    return out


def _same_stem(a: str, b: str) -> bool:
    """Two inflections of one stem ("encrypted" and "encryption", "wiping"
    and "wiped"), or a short word and its plural ("key" and "keys"). A
    three-letter stem counts only when both words carried a verb's
    inflection, so "same" is not "SAM", "note" not "not" nor "ration"
    "rated". Lexical ceiling: two words that reduce to one stem by accident
    ("files", "filled") match."""
    if b in (a + "s", a + "es") or a in (b + "s", b + "es"):
        return True
    return any(sa == sb and (len(sa) >= 4 or (len(sa) == 3 and {fa, fb} <= _VERB_SUFFIXES))
               for sa, fa in _stems(a) for sb, fb in _stems(b))


def _agent_ending(stem: str, rest: str) -> bool:
    """``rest`` after ``stem`` is an "-er" ending (the stem's last consonant
    may double): the doer or the tool, another thing than the stem names -
    the installer is not the install, the downloader not the download."""
    if rest[:1] == stem[-1:] and rest[1:] in ("er", "ers"):
        return True
    return rest in ("er", "ers")


def _overlap(qual: set[str], words: set[str], core: set[str] | frozenset[str] = frozenset()) -> int:
    return sum(1 for q in qual if any(_same_word(q, w, core) for w in words))


_RELATIVE_TAIL_RE = re.compile(r"(?i)\s+(?:that|which|whose|where|who|whom)\s+.*$")


# ── the phrase a part asks for ────────────────────────────────────────────
#
# The kind a part asks for is named by the head of the phrase it asks about,
# not by any kind word in it: "which mail server relayed the message" asks
# for a server, "which hosts contacted the C2 domain" for hosts, "which hash
# algorithms were used" for algorithms, which no kind names. The sets below
# are closed word classes of English and German grammar (function words and
# verb forms; no case or domain knowledge). They mark where the asked phrase
# starts and where it ends.
_AUX = frozenset("""is are was were be been being am do does did has have had can could will would shall
should may might must ist sind war waren wurde wurden wird werden hat haben hatte hatten kann können konnte
konnten muss müssen musste mussten soll sollen sollte sollten darf dürfen""".split())
_DET = frozenset("""the a an its their his her our your this that these those each every all any some both no
one two three several der die das den dem des ein eine einen einem eines jede jeder jedes jeden alle beide""".split())
_WH_DET = frozenset("which what welche welcher welches welchen welchem".split())
# A question adverb asks for a place, a manner or a reason: no phrase, no kind.
_WH_ADVERB = frozenset("where how why wo wie warum weshalb wieso woher wohin".split())
# Prepositions and relativizers: what follows describes the phrase. The
# single-word prepositions of English and German are a closed class of
# grammar. Left out are the words that mostly play another part where a
# phrase is read: a conjunction or a verb ("as", "like", "but", "save"), a
# modifier before its noun ("past", "following", "next"), a verb's particle
# ("up", "down", "off", "out"), and German "an", the English article.
_TAIL_WORDS = frozenset("""that which whose where who whom against during on in to of for from with by at per
into via than about above across after along alongside among amongst around before behind below beneath beside
besides between beyond concerning despite except excluding including inside near onto outside over regarding
since through throughout toward towards under until upon within without
von bei auf aus nach über unter mit für gegen während zu im am vom zum zur durch vor hinter neben zwischen seit
bis ohne um innerhalb außerhalb oberhalb unterhalb wegen trotz entlang ins ans beim""".split())
_CONJ = frozenset("and or but nor und oder sowie aber".split())
# Past forms no "-ed" marks, of verbs whose form is no everyday noun and
# no modifier before one ("sent mail" is why "sent" is not here): after the
# phrase's first word such a form is the verb.
_IRREGULAR_PAST = frozenset("""ran gave took made held wrote began got went came kept left knew became
brought chose stole told broke drew grew threw hid gab nahm schrieb kam ging fand hielt lief begann
stahl""".split())
# "the name of the account", "a list of hosts": the of-phrase is what is asked.
_TRANSPARENT = frozenset("name names list lists liste set".split())
# A partitive: selecting words, a link, then the set selected from ("one of
# the hosts", "which of the hosts", "einer der Hosts"). How many are asked
# is the selecting words' number, not the set's. ``_ONE`` holds the forms
# that are singular; a wh-determiner with no number of its own takes it
# from the verb, whose singular auxiliaries are ``_AUX_ONE``.
_PART_LINK = frozenset("of von der".split())
_ONE = frozenset("one einer eine eines einem einen welcher welches welchem welchen".split())
_AUX_ONE = frozenset("is was has does ist war wurde wird hat hatte kann konnte muss musste soll sollte darf".split())
_RELATIVIZER = frozenset("that which whose where who whom".split())
# A head that takes its kind from the kind word before it: "file name",
# "build number", "time zone setting". The noun says that an attribute is
# asked, the kind word which one. The plural of the last three names a set
# of things ("the user settings") and takes no kind.
_GENERIC = frozenset("name names number numbers value values setting configuration information".split())
# The verbs a brief opens an instruction with, a phrasal one with its
# particle ("find out", "search for"): a closed list of instruction English.
# What follows the verb is what is asked. "document" is the verb only
# before a determiner or a question word; elsewhere it is the noun.
LEAD_VERB_RE = re.compile(
    r"(?i)^(?:locate|identify|determine|recover|establish|reconstruct|characteri[sz]e|list|name|"
    r"find(?:\s+out)?|search\s+for|look\s+(?:for|at|into)|report\s+on|extract|show|assess|describe|"
    r"explain|check|verify|confirm|bound|use|and|then|document(?=\s+(?:the|an?|all|each|every|any|"
    r"which|what|how|when|where|who|whether)\b))\b\s*")
# A token written as a value or a name, not as a word of the sentence: a
# capital first, a digit beside a letter, an inner dot, a slash, an
# underscore, an @. A bare number counts or numbers the noun before it.
_VALUE_SHAPE_RE = re.compile(r"(?i:[a-z]\d|\d[a-z])|^[A-ZÄÖÜ]|\w\.\w|[/\\_@]")
_COUNT_OPEN_RE = re.compile(r"(?i)^(?:how\s+many|how\s+much|wie\s*viele|(?:the\s+)?(?:number|count)\s+of|"
                            r"(?:die\s+)?anzahl)\b")
_YES_NO_OPEN_RE = re.compile(_YES_NO_OPEN, re.I)
_WHO_OPEN_RE = re.compile(r"(?i)^(?:who|whom|whose|wer|wem|wen|wessen)\b")
# The rows that name a kind of value: what a phrase's head can be.
_VALUE_WORDS = tuple((i, rx, kind) for i, (rx, kind) in enumerate(_TYPE_WORDS)
                     if kind not in ("relation", "yes_no", "list"))
_PLURAL_FORMS = frozenset({"konten", "dateien", "pfade", "domänen", "seriennummern", "prüfsummen",
                           "zugangsdaten", "suchanfragen"})


def _word(token: str) -> str:
    return re.sub(r"(?:'s|’s)$", "", token.strip(".,;:?!()\"'“”‘’").casefold())


def _plural(token: str) -> bool:
    """A plural form by its ending: "-s", but not "-ss", "-us" or "-is"
    ("address", "status", "analysis"); the German forms are the table's."""
    w = _word(token)
    return (len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is"))) or w in _PLURAL_FORMS


def _s_form(token: str) -> bool:
    """A lower-case "-s" form: a present-tense verb or a plural noun. A
    capital marks a product or a name ("Windows", "Kerberos"), which is
    neither."""
    return token[:1].islower() and _plural(token)


def _past_form(w: str) -> bool:
    """An "-ed" form; a hyphenated one is a compound modifier ("web-based")."""
    return len(w) >= 4 and w.endswith("ed") and not w.endswith("eed") and "-" not in w


def _asked(text: str) -> str:
    """``text`` after the instruction verbs that open it. A verb with
    nothing after it, or joined to what follows ("LIST-3"), is no
    instruction."""
    text = " ".join(str(text or "").split())
    while True:
        m = LEAD_VERB_RE.match(text)
        if not m or not m.group(0).endswith(" ") or m.end() == len(text):
            return text
        text = text[m.end():]


def _kind_hits(phrase: str) -> list[tuple[int, int, str, int, str]]:
    """Every kind word in ``phrase``: (end of its word, table row, kind,
    start, the match)."""
    out = []
    for row, rx, kind in _VALUE_WORDS:
        for m in rx.finditer(phrase):
            end = m.end() + len(re.match(r"[\w'’-]*", phrase[m.end():]).group(0))
            out.append((end, row, kind, m.start(), m.group(0)))
    return out


def _head_kind(phrase: str) -> tuple[str | None, bool]:
    """The kind the head of ``phrase`` names, and whether it asks for
    several. The head is the kind word that ends last (the table's order
    among those ending together: "computer name" is a host). A generic head
    takes the kind word before it ("file name", "build number"). A singular
    kind word before another noun modifies that noun and names nothing
    ("domain controller", "hash algorithms"); a plural one is the subject of
    what follows ("accounts show logons")."""
    hits = _kind_hits(phrase) if phrase else []
    if not hits:
        return None, False
    last = max(h[0] for h in hits)
    best = min((h for h in hits if h[0] == last), key=lambda h: h[1])
    if re.fullmatch(r"(?i)names?", best[4]):
        before = [h for h in hits if h[0] < best[3] and not phrase[h[0]:best[3]].strip()]
        if before:
            best = min(before, key=lambda h: h[1])
    rest = [w for w in phrase[last:].split() if _word(w)]
    if rest and _word(rest[0]) in _GENERIC:
        last += len(phrase[last:]) - len(phrase[last:].lstrip()) + len(rest[0])
        rest = rest[1:]
    many = _plural(phrase[:last].split()[-1])
    if rest and not many:
        return None, False
    return best[2], many


def _contact_clause(toks: list[str], d: int) -> bool:
    """Whether the determiner at ``d`` opens a clause that describes the
    words before it ("the accounts the intruder created"): its subject, then
    a past form or an auxiliary. "that" is also the relativizer: before a
    determiner it is nothing else ("that the hosts use"), and its clause
    may open with the verb ("that ran the tool")."""
    relative = _word(toks[d]) in _RELATIVIZER
    for k in range(d + 1, len(toks)):
        w = _word(toks[k])
        if w in _DET and relative and k == d + 1:
            return True
        if w in _DET or w in _TAIL_WORDS or w in _CONJ:
            return False
        if (relative or k > d + 1) and (w in _AUX or w in _IRREGULAR_PAST or _past_form(w)):
            return True
    return False


def _selecting(toks: list[str], start: int) -> list[str]:
    """The words that select from the set the phrase at ``start`` names:
    the one before the partitive link among the words skipped before the
    phrase ("which of the hosts"), with the word before a singular one
    ("which one of", "each one of"). Empty when no link stands there."""
    pre = [_word(t) for t in toks[:start]]
    link = next((k for k in range(1, len(pre)) if pre[k] in _PART_LINK), 0)
    return pre[max(0, link - (2 if pre[link - 1] in _ONE else 1)):link] if link else []


def _selects_one(toks: list[str], start: int, j: int) -> bool:
    """Whether a partitive before the phrase ``toks[start:j]`` asks for one
    of the set the phrase names. A singular selecting word says so ("one of
    the hosts"; "each one of" selects all). A wh-determiner has no number:
    the verb of its clause says it. That is the first auxiliary after the
    phrase, whatever describes the set in between ("which of the accounts
    on the DC was disabled", "... deleted by the intruder was recovered");
    a relative clause's own auxiliaries are passed over ("... that were
    breached was wiped"). Or it is a "-s" form: right after the phrase
    ("which of the hosts runs the service"), or behind what a preposition
    or a relativizer opens there, after a word of that tail and before a
    determiner, its object ("... in the DMZ runs the service"). Before any
    other word such a form is as often a plural noun ("... in the DMZ ran
    scripts on the server") and is not read. "does" before a determiner
    agrees with the subject that follows it, and a past form before its
    object is the verb and has no number, outside a relative clause:
    there, and where no verb shows one, the set's own number stands
    ("which of the hosts ran the tool"). No word list gates the scan, so a
    word it does not know never hides a singular auxiliary."""
    sel = _selecting(toks, start)
    if not sel:
        return False
    if sel[-1] in _ONE:
        return sel[0] not in ("each", "every")
    if not any(w in _WH_DET for w in sel):
        return False
    n, k = len(toks), j
    tail = j < n and _word(toks[j]) in _TAIL_WORDS
    relative = False
    while k < n:
        w, nxt = _word(toks[k]), _word(toks[k + 1]) if k + 1 < n else ""
        if w in _AUX:
            return w in _AUX_ONE and not (w == "does" and nxt in _DET)
        if nxt in _DET and not relative and (w in _IRREGULAR_PAST or _past_form(w)):
            return False
        if _s_form(toks[k]) and w not in _DET and w not in _TAIL_WORDS and (k == j or (
                tail and nxt in _DET and not _kind_hits(toks[k]) and _word(toks[k - 1]) not in _DET
                and _word(toks[k - 1]) not in _TAIL_WORDS)):
            return True
        k += 1
        if w in _RELATIVIZER:
            relative = True
            while k < n and _word(toks[k]) in _AUX:
                k += 1
    return False


def _ends_phrase(toks: list[str], j: int, start: int) -> bool:
    """Whether the asked phrase that began at ``start`` ends before word
    ``j``: at a function word, or at the verb (a past form; a word before a
    determiner that opens no clause about it; a "-s" form before a
    preposition other than "of", which joins two nouns, or after a singular
    head before a bare object). A question a wh-word opens has its verb, so
    there a "-s" form before a determiner is the verb whatever follows,
    unless "that" opens a relative clause about it, and a word after a
    plural, before a preposition, is the base verb. After a head already
    named, a "-s" form before "that" is the head's verb anywhere, its clause
    the complement ("which host shows that the malware ran")."""
    w = _word(toks[j])
    if w in _CONJ:
        # "the IP addresses and domains": a second head; "the first and last
        # logon times": a modifier shared by one head.
        return _head_kind(" ".join(toks[start:j]))[0] is not None
    if w in _AUX or w in _TAIL_WORDS or w in _DET or w in _IRREGULAR_PAST:
        return True
    nxt = _word(toks[j + 1]) if j + 1 < len(toks) else ""
    if _past_form(w):
        # A past form before an object, a tail or the end ("relayed the
        # message"), or after a head already named ("which user deleted
        # files"); before its noun it is a modifier ("the deleted files").
        if not nxt or nxt in _DET or nxt in _TAIL_WORDS or nxt in _AUX \
                or _head_kind(" ".join(toks[start:j]))[0] is not None:
            return True
    if not nxt:
        return False
    cut = len(" ".join(toks[start:j]))
    if _kind_hits(toks[j]) or any(h[3] < cut < h[0] for h in _kind_hits(" ".join(toks[start:j + 1]))):
        # A kind word, alone or as the last word of a kind's phrase begun
        # before it ("IP addresses", "time zones"), is a verb only before
        # its object, after a head already named that it agrees with: "which
        # server hosts the site", "which servers host the site"; "which mail
        # server the attacker used" and "the service accounts the intruder
        # created" have no verb there.
        kind, many = _head_kind(" ".join(toks[start:j]))
        return nxt in _DET and kind is not None and (many or _plural(toks[j])) \
            and not _contact_clause(toks, j + 1)
    wh = start > 0 and (_word(toks[start - 1]) in _WH_DET or any(s in _WH_DET for s in _selecting(toks, start)))
    if nxt in _DET:
        # a verb before its object: "runs the web server"; a plural noun
        # before a clause about it: "the USB devices the user connected",
        # "which USB devices that the user connected"; after a named head
        # the word before "that" is its verb ("which file proves that ...")
        if nxt in _RELATIVIZER and _head_kind(" ".join(toks[start:j]))[0] is not None:
            return True
        return (wh and nxt not in _RELATIVIZER) or not (_s_form(toks[j]) and _contact_clause(toks, j + 1))
    if _s_form(toks[j]):
        kind, many = _head_kind(" ".join(toks[start:j]))
        if kind is not None and not many:
            # the verb of a singular head before a bare object: a written
            # value or a name ("which user runs mimikatz.exe"), or in a
            # question a kind word that ends the clause ("which host runs
            # services"; "which user settings file was changed" goes on)
            if _VALUE_SHAPE_RE.search(toks[j + 1].lstrip("\"'`“‘(")):
                return True
            after = _word(toks[j + 2]) if j + 2 < len(toks) else ""
            if wh and _kind_hits(toks[j + 1]) and (not after or after in _TAIL_WORDS or after in _CONJ):
                return True
    return nxt in _TAIL_WORDS and nxt != "of" and (_plural(toks[j]) or (wh and _s_form(toks[j - 1])))


def _focus(text: str) -> tuple[str | None, bool]:
    """The phrase a part asks for, and whether a partitive selects one of
    the things it names (``_selects_one``). The phrase is the part's words
    after a leading wh-determiner, determiners and an imperative, up to
    where ``_ends_phrase`` says. None when a question adverb (where, how,
    why) asks for a place, a manner or a reason, which no phrase of the part
    names."""
    toks = [t for t in str(text or "").split() if _word(t)]
    n, i = len(toks), 0
    if n > 1 and _word(toks[1]) in _WH_DET and (_word(toks[0]) in _TAIL_WORDS or (
            n > 2 and not _kind_hits(toks[0]) and not _plural(toks[0])
            and _word(toks[2]) not in _AUX | _DET | _IRREGULAR_PAST and not _past_form(_word(toks[2])))):
        # "with which credentials"; an instruction before the phrase it asks
        # for ("decide which hosts ..."), not a noun before a clause about it
        # ("malware which was dropped", "traffic which reached the server")
        i = 1
    if i < n and _word(toks[i]) in _WH_ADVERB:
        return None, False
    if i < n and _word(toks[i]) in _WH_DET:
        i += 1
        if i < n and _word(toks[i]) in _AUX:
            i += 1                              # "what is the X": the complement
    while True:
        while i < n and (_word(toks[i]) in _DET or (_word(toks[i]) == "of" and i > 0)):
            i += 1
        # an imperative before its object: one word that names no kind and
        # is no "-s" form ("the logons the user made"), then a determiner
        if i + 1 < n and _word(toks[i + 1]) in _DET and not _kind_hits(toks[i]) and not _plural(toks[i]):
            i += 1
            continue
        break
    if i >= n:
        return "", False
    j = i + 1
    while j < n and not _ends_phrase(toks, j, i):
        j += 1
    one = _selects_one(toks, i, j)
    if j + 1 < n and j - i == 1 and _word(toks[j]) == "of" and _word(toks[i]) in _TRANSPARENT:
        inner, inner_one = _focus(" ".join(toks[j + 1:]))
        return inner or toks[i], one or inner_one
    return " ".join(toks[i:j]), one


def _table_kind(text: str, kinds: Iterable[str] | None = None) -> str | None:
    """The first row of the table (among ``kinds``) with a word anywhere in
    ``text``, the words before a relative clause first."""
    for candidate in dict.fromkeys((_RELATIVE_TAIL_RE.sub("", text), text)):
        for rx, kind in _TYPE_WORDS:
            if (kinds is None or kind in kinds) and rx.search(candidate):
                return kind
    return None


def _states(text: str) -> bool:
    """A statement, not a question or a phrase: no wh-word opens it and,
    outside a relative clause, a present-tense verb stands before its
    object ("the file reports the IP address")."""
    toks = [t for t in _RELATIVE_TAIL_RE.sub("", text).split() if _word(t)]
    if not toks or _word(toks[0]) in _WH_DET:
        return False
    return any(_s_form(toks[k]) and not _kind_hits(toks[k]) and _word(toks[k + 1]) in _DET
               and not _contact_clause(toks, k + 1) for k in range(1, len(toks) - 1))


def type_for(part_text: str) -> str | None:
    """The kind of value ``part_text`` asks for, or None when its words name
    no kind (a bare "address", a phrase with no kind word).

    An opener settles it (a count phrase, a yes/no opener, who). Otherwise
    the head of the asked phrase names the kind: "the artefact that binds
    the account" asks for an artefact, "which file did the user open" for a
    file. A part whose kind words stand only outside that phrase still asks
    for a thing, of a kind no word names: several of them when the phrase is
    plural and no partitive selects one (list), one otherwise (name);
    neither is printed as a value. A
    how/why part asks for no phrase, so a kind word in it types nothing. A
    statement whose subject names a kind ("the file reports the IP address")
    is no question about its subject: it keeps the first kind its words
    name.

    Lexical ceiling, where no form tells a verb from a noun. A verb no rule
    marks (a base form outside a wh-question, an irregular form outside the
    list, a "-s" form before a bare common noun) is read as part of the
    phrase. A plural that names no kind, before a clause without "that", is
    the verb in a wh-question ("which user profiles the intruder opened"
    reads the user) and a noun elsewhere; after a named head, before
    "that", it is the head's verb anywhere ("the host logs that the
    attacker cleared" reads the host), where a "-s"
    verb before an object a past form describes is then read as that noun
    ("the host runs the service installed on the DC": no kind). In a
    wh-question a "-s" modifier before a noun and a preposition reads as
    subject and verb. A kind word used in another sense types its kind
    ("the attack path" asks for no file)."""
    text = _asked(part_text)
    if _COUNT_OPEN_RE.match(text):
        return "count"
    if _YES_NO_OPEN_RE.match(text):
        return "yes_no"
    if _WHO_OPEN_RE.match(text):
        return "name"
    phrase, one = _focus(text)
    kind = _head_kind(phrase)[0] if phrase else None
    if kind:
        return _table_kind(text, VALUE_TYPES - {"list"}) or kind if _states(text) else kind
    table = _table_kind(text)
    if table not in VALUE_TYPES - {"list"}:
        return table
    if phrase is None:
        return _table_kind(text, ("relation", "list"))
    if table == "count":
        return table                            # "the total number of accounts": a count wherever its words stand
    return "list" if phrase and not one and _plural(phrase.split()[-1]) else "name"


@functools.lru_cache(maxsize=4096)
def asks_many(part_text: str) -> bool:
    """Whether the part asks for several values of its kind: the kind word
    that heads its phrase is plural ("which IP addresses", "the plan
    documents") and no partitive selects one of them ("one of the files",
    "which of the hosts was breached first"). Where the verb agrees with a
    subject after it ("which of the hosts was the file copied to"), one is
    read. Read from the part's text alone."""
    phrase, one = _focus(_asked(part_text))
    return bool(phrase) and not one and _head_kind(phrase)[1]


_TAIL_RE = re.compile(r"(?i)\s+(?:that|which|whose|where|who|whom|against|during|on|in|to|of|for|from|with|by|at|per|into)\s+.*$")


def qualifier(part_text: str) -> set[str]:
    """The part's own words beyond the kind it names: what tells its value
    from another value of the same kind. The core of the part (its words
    before a relative clause or a prepositional tail) is what a clause
    must carry; the tail only describes it."""
    core = _TAIL_RE.sub("", " ".join(str(part_text or "").split()))
    words = {t for t in _tokens(core) if t not in _KIND_WORDS}
    if words:
        return words
    return {t for t in _tokens(part_text) if t not in _KIND_WORDS}


# ── recognisers ───────────────────────────────────────────────────────────

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b|\b[0-9A-Fa-f]{12}\b")
_TLDS = (
    "com|net|org|edu|gov|mil|int|info|biz|name|pro|io|co|eu|us|uk|de|fr|nl|ru|cn|jp|kr|"
    "br|au|ca|ch|at|se|no|dk|fi|pl|cz|es|it|be|ie|pt|gr|hu|ro|tr|in|mx|ar|za|nz|sg|hk|tw|"
    "local|onion|internal|lan|corp|home"
)
_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + _TLDS + r")\b(?![\w.-]*\.[a-z]{2,4}\b(?:$|[^\w.]))")
# Closing quotes, backticks and braces end a URL, as in core.entities.
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]`”’»}]+", re.I)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b(?![\w.-]*\[\d+\])")
_DOMAIN_USER_RE = re.compile(r"\b([A-Za-z][\w-]{1,30})\\([A-Za-z][\w.$-]{1,30})\b(?!\\)")
_SID_RE = re.compile(r"\bS-1-\d+(?:-\d+){1,14}\b")
# One principal written twice, its name and its SID in apposition:
# "jane.doe (S-1-5-21-...)" or "S-1-5-21-... (jane.doe)". A name is one
# token, DOMAIN\user or two capitalised words ("Jane Doe"), on either side.
_SID_APPOSITION_RE = re.compile(
    r"(?P<name>\b(?:[A-Za-z][\w-]{1,30}\\[A-Za-z][\w.$-]{1,63}|[A-Z][\w.'’-]+\s+[A-Z][\w.'’-]+"
    r"|[A-Za-z][\w.$-]{1,63}))\s*\(\s*(?:SID\s*:?\s*)?"
    r"(?P<sid>S-1-\d+(?:-\d+){1,14})\s*\)"
    r"|(?P<sid2>\bS-1-\d+(?:-\d+){1,14})\s*\(\s*(?P<name2>[A-Za-z][\w-]{1,30}\\[A-Za-z][\w.$-]{1,63}"
    r"|[A-Z][a-z]+ [A-Z][a-z]+|[A-Za-z][\w.$-]{1,63})\s*\)")
# A quoted principal follows its cue directly ("account 'jdoe'") or a
# naming verb after it ("the user of the notebook is 'Mr. Smith'"); a quoted
# title elsewhere in the sentence is not a name.
_QUOTED_PRINCIPAL_RE = re.compile(
    r"(?i)\b(?:accounts?|users?|usernames?|profiles?|principals?|konto|benutzer|(?:logon|login)\s+names?)\b"
    r"(?:(?:\s+[\w.$\\-]+){0,6}?\s+(?:named|called|names?|is|was|ist|war|heißt|lautet|:|=))?"
    r"\s+(?:" + paired_quotes(40) + ")")
# "the main user of the notebook is Mr. Smith", "the account was MrSmith":
# after an account cue and a copula, a capitalised name of one or two
# words (a title's stop allowed) is the account, quoted or not.
_COPULA_PRINCIPAL_RE = re.compile(
    r"(?i)\b(?:accounts?|users?|usernames?|profiles?|principals?|konto|benutzer|(?:logon|login)\s+names?)\b"
    r"(?:\s+[\w.$\\-]+){0,7}?\s+(?:is|was|were|ist|war|heißt|lautet|=|:)\s+"
    r"(?:" + paired_quotes(40) + "|"
    r"(?P<bare>(?-i:[A-Z][a-z]{0,3}\.\s+[A-Z][\w$-]+|[A-Z][\w$-]+(?:\s+[A-Z][\w$-]+)?)))")
_LOCATION_NOUN_RE = re.compile(
    r"(?i)\b(?:folders?|director(?:y|ies)|paths?|locations?|files?|drives?|shares?|"
    r"ordner|pfade?|verzeichnis(?:se)?|dateien?|laufwerke?)\b")
_TITLE_STOP_RE = re.compile(r"^([A-Z][a-z]{0,3})\.\s+([A-Z][\w$-]*)")
_PATH_ON_RE = re.compile(r"^\.?\s+[^\s\\,;]+\\")


def _title_stop(name: str) -> str:
    """"Mr. The": a short title's stop before a function word ends the
    sentence; the name is the title alone."""
    m = _TITLE_STOP_RE.match(name)
    if m and m.group(2).lower() in _STOP:
        return m.group(1)
    return name


def _continues_name_or_path(user: str, after: str) -> bool:
    """The text after a DOMAIN\\user match goes on as a path ("Settings\\
    J Doe\\...") or as a titled name ("Settings\\Mr. Smith"): the match is a
    cut path segment, not an account."""
    if _PATH_ON_RE.match(after):
        return True
    m = _TITLE_STOP_RE.match(user + after)
    return bool(m) and m.group(1) == user and m.group(2).lower() not in _STOP


_NOT_A_NAME = frozenset({
    "windows", "microsoft", "the", "this", "that", "not", "unknown", "none", "n/a", "local",
    "domain", "administrator", "system", "guest", "a", "an",
    # logon types and outcome words are attributes of a logon, not names
    "interactive", "network", "batch", "service", "unlock", "networkcleartext", "newcredentials",
    "remoteinteractive", "cachedinteractive", "successful", "success", "failed", "failure",
    "enabled", "disabled", "locked", "active", "inactive", "expired",
})
# Words that follow "account" or "user" in prose without naming one.
_NOT_A_PRINCIPAL = frozenset({
    "creation", "created", "name", "names", "via", "on", "in", "that", "which", "with", "the",
    "was", "is", "and", "or", "for", "of", "to", "from", "by", "per", "used", "logged", "deleted",
    "has", "had", "profile", "profiles", "account", "accounts", "activity", "data", "folder",
    "level", "rights", "id", "ids", "sid", "sids", "list", "management", "control", "lockout",
    "policy", "settings", "enumeration", "discovery", "logon", "login", "takeover", "abuse",
})
_HOSTLIKE_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9]{1,20}\d\b")
# An upper-case hyphenated name with a digit somewhere (DESKTOP-4K7QW2M,
# N-7Q4XK2LM9PZ3, CORP-DC01), never a technique or vulnerability id.
_UPPER_HYPHEN_HOST_RE = re.compile(r"\b(?!CVE-|MS\d\d-|T\d{4})[A-Z][A-Z0-9]{0,15}-[A-Z0-9]{2,20}\b")
_UPPER_HOST_RE = re.compile(r"\b[A-Z][A-Z0-9]{1,14}\d\b")
_FQDN_RE = re.compile(r"(?i)\b[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,5}\.(?:" + _TLDS + r")\b")
_NODE_ID_RE = re.compile(r"(?i)^(?:[A-Z]\d{4}|task-\d{4}|F-\d{3})$")
# Tokens shaped like a bare upper-case host name that name a format, a hash
# algorithm, a service pack, an architecture, a protocol or a unit instead.
_TECH_TOKENS = frozenset({
    "E01", "EX01", "E02", "EWF", "DD", "RAW", "AFF", "VMDK", "VHD", "VHDX", "ISO", "MD5", "SHA1",
    "SHA256", "SHA512", "CRC32", "SP1", "SP2", "SP3", "SP4", "X64", "X86", "AMD64", "ARM64", "IA64",
    "NTFS", "FAT12", "FAT16", "FAT32", "EXFAT", "UTC", "GMT", "RID", "SID", "PID", "UID", "GID",
    "ID", "IP", "IPV4", "IPV6", "MAC", "USB", "CD", "DVD", "CDR", "RAM", "ROM", "GB", "MB", "KB",
    "TB", "IE", "IE6", "IE7", "IE8", "MS", "OS", "PE", "PE32", "DLL", "EXE", "ZIP", "RAR", "TS",
    "EVTX", "EVT", "CSV", "XML", "TSV", "PST", "OST", "MFT", "USN", "LNK", "PF", "AWS", "S3",
    "T1", "Q1", "Q2", "Q3", "Q4", "H1", "H2", "V1", "V2", "PC", "RM", "RM1", "RM2", "RM3", "TCP",
    "UDP", "HTTP", "HTTPS", "FTP", "SMB", "RDP", "SSH", "DNS", "DHCP", "C2", "VPN", "VPS",
    "POP3", "IMAP", "IMAP4", "SMTP", "NNTP", "LDAP", "NTLM", "SSL", "TLS", "HTML", "HTML5", "UTF8",
})
# Identifiers shaped like host names that are not hosts.
_NOT_HOST_RE = re.compile(r"(?i)^(?:CVE-|MS\d\d-|T\d{4}(?:\.\d{3})?$|KB\d+$|RID-?\d)")
_RID_NAME_RE = re.compile(r"\b([A-Z][\w.'’-]+(?:\s+[A-Z][\w.'’-]+)?)\s*\(RID\s*\d+\)")
_WELL_KNOWN_ACCOUNTS = frozenset({
    "administrator", "administrateur", "guest", "system", "root", "krbtgt", "defaultaccount",
    "defaultuser0", "wdagutilityaccount", "helpassistant", "support_388945a0",
})
# A time keeps the zone words that follow it: "UTC", "Z", an offset, "local
# time" or "<host> time", so a local time never reads as UTC in a report.
_ISO_DT_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:\s?(?:Z\b|UTC\b|GMT\b|[+-](?:0\d|1[0-4]):?[0-5]\d\b|local(?:\s+time)?\b|"
    r"[A-Za-z][\w-]{1,15}\s+(?:local\s+)?time\b))?)?")
_UTC_MARK_RE = re.compile(r"(?i)\b(?:utc|gmt|z)\b|[+-]00:?00\b")
_MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december|"
           "jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec|"
           "januar|februar|märz|maerz|mai|juni|juli|oktober|dezember")
_WORD_DATE_RE = re.compile(
    r"(?i)\b(?:\d{1,2}\.?\s+(?:" + _MONTHS + r")\.?\s+\d{4}|(?:" + _MONTHS + r")\.?\s+\d{1,2},?\s+\d{4})\b")
_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
# A Windows path whose segments may carry spaces ("C:\\Shares\\Finance Team\\Quarterly
# Plan.txt"): the final segment ends at an extension; a directory path keeps
# the no-space form.
# A backtick is the code span around a path in prose, never part of it.
_WIN_PATH_RE = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\:*?\"<>|\s`][^\\:*?\"<>|\n`]*?\\)*[^\\:*?\"<>|\s`][^\\:*?\"<>|\n`]*?\.[A-Za-z0-9]{1,5}(?=[\s,;:)\]\"'`\u201d\u2019\u00bb]|\.(?:\s|$)|$)"
    r"|\b[A-Za-z]:\\(?:[^\\:*?\"<>|\s`][^\\:*?\"<>|\n`]*?\\)+"
    r"|\b[A-Za-z]:\\(?:[^\\\s:*?\"<>|`]+\\)*[^\\\s:*?\"<>|`]*")
_QUOTED_FILE_RE = re.compile(r"[\"“‘']([^\"”’'\n]{1,120}?\.[A-Za-z0-9]{1,5})[\"”’']")
_UNIX_PATH_RE = re.compile(r"(?<![\w.])/(?:[\w.+-]+/)+[\w.+-]+")
# A relative forward-slash path as prose writes a profile folder
# ("Documents and Settings/J Doe/NTUSER.DAT"): at least two separators, and
# it ends in a file name with a known extension or at a separator. A segment
# is one word, or capitalised words joined by single spaces with at most one
# short lower-case word among them ("Documents and Settings"), so the prose
# before the path mostly stays out of it; "and/or", "TCP/IP", a date or a
# time-zone name is no path. Ceiling: a capitalised word and one short word
# just before a path ("Found in Windows/...") join its first segment.
# A backtick is the code span around a relative path, never part of it.
_REL_WORD = r"[^\s/\\,;:()\"'<>|`]+"
_REL_CAP_WORD = r"[A-Z0-9][^\s/\\,;:()\"'<>|`]*"
_REL_SEG = (rf"(?:{_REL_CAP_WORD}(?: {_REL_CAP_WORD})*(?: [a-z]{{1,3}}(?: {_REL_CAP_WORD})+)?"
            rf"|{_REL_WORD})")
_REL_SLASH_PATH_RE = re.compile(rf"(?<![\w./\\:@-])((?:{_REL_SEG}/){{2,}})({_REL_SEG})?")
# CamelCase registry value names ("RegisteredOwner", "CurrentVersion") and
# the hive names label a value; neither is a person's or a thing's name.
_REGISTRY_LABEL_RE = re.compile(r"^(?:[A-Z][a-z]+){2,}$|^(?:SOFTWARE|SYSTEM|SAM|SECURITY|NTUSER(?:\.DAT)?|USRCLASS(?:\.DAT)?|DEFAULT)$")
_NETBIOS_DOMAIN_RE = re.compile(
    r"(?i)\b(?:primary\s+|logon\s+)?(?:domain|workgroup|dom[aä]ne|arbeitsgruppe)\b"
    r"(?:\s+(?:name|is|was|=|:|ist|lautet|heißt))*\s+['\"‘’“”]?(?-i:([A-Z][A-Z0-9-]{1,14}))['\"‘’“”]?(?![\w.-])")
_FILENAME_RE = re.compile(r"\b(?=[\w#@$-]{0,63}[A-Za-z])[\w#@$()\[\]-]{1,64}\.(?:[A-Za-z0-9]{1,5})\b")
_GUID_RE = re.compile(r"\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?")
_VOLUME_SERIAL_RE = re.compile(r"\b[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}\b")
_SERIAL_RE = re.compile(r"(?i)\b(?:serial(?:\s+number)?|s/n|seriennummer)\s*[:#]?\s*([A-Za-z0-9&_{}\-]{6,64})")
_ZONE_RE = re.compile(
    r"\b(?:[A-Z][a-z]+(?: [A-Z][a-z]+)? (?:Standard|Daylight|Summer) Time|UTC\s?[+-]\s?\d{1,2}(?::\d{2})?|"
    r"GMT\s?[+-]\s?\d{1,2}(?::\d{2})?|(?:Europe|America|Asia|Africa|Australia|Pacific|Atlantic)/[A-Za-z_]+|"
    r"CE[S]?T|EE[S]?T|WE[S]?T|[ECMP][SD]T|AK[SD]T|H[SD]T|MEZ|MESZ)\b|\bBias\s*[:=]?\s*-?\d{1,4}\b")
_OS_RE = re.compile(
    r"\b(?:Windows\s+(?:XP|Vista|7|8(?:\.1)?|10|11|2000|NT|Server\s+\d{4}(?:\s+R2)?)(?:\s+(?:Professional|Home|Pro|"
    r"Enterprise|Ultimate|Education|Datacenter|Standard|Evaluation))*(?:\s+(?:SP|Service Pack)\s?\d)?|"
    r"Ubuntu\s+\d+\.\d+|Debian\s+\d+|CentOS\s+\d+|macOS\s+[\d.]+|build\s+\d+(?:\.\d+)*|"
    r"\d+\.\d+\.\d{4,5}(?:\.\d+)?)\b")
_NUMBER_RE = re.compile(
    r"(?i)\b(?:\d{1,6}|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|none|zero|"
    r"ein|eine|einen|zwei|drei|vier|fünf|sechs|sieben|acht|neun|zehn|elf|zwölf|keine?|null)\b")
# The cardinal number words _NUMBER_RE and answer_synthesis._NUMBER_WORD_RE
# read, with their values (English and German), for a reader that needs the
# number itself (tools._gates.host_count_grounding). The two regexes keep
# their own spellings; a pin holds every word here inside both.
NUMBER_WORDS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "null": 0, "ein": 1, "eine": 1, "einen": 1,
    "zwei": 2, "drei": 3, "vier": 4, "fünf": 5, "sechs": 6, "sieben": 7, "acht": 8, "neun": 9, "zehn": 10,
    "elf": 11, "zwölf": 12}
# The generic name kind, not principals: any capitalised or quoted phrase,
# so its quotes stay one loose class.
_NAME_RE = re.compile(r"\b(?:[A-Z][\w'’.-]+(?:\s+[A-Z][\w'’.-]+){0,3})\b|['\"‘“]([^'\"‘’“”]{2,60})['\"’”]")
_ARTIFACT_TOKEN_RE = re.compile(r"\b[\w$#@-]{2,64}\.(?:[A-Za-z0-9]{1,5})\b")


def _valid_ipv4(token: str) -> bool:
    try:
        ipaddress.IPv4Address(token)
        return True
    except ValueError:
        return False


def _valid_ipv6(token: str) -> bool:
    try:
        ipaddress.IPv6Address(token)
        return True
    except ValueError:
        return False


def _spans(rx: re.Pattern[str], text: str, group: int = 0):
    for m in rx.finditer(text):
        val = m.group(group) if group else m.group(0)
        if val:
            yield val, m.start(group) if group else m.start()


_NAME_PART_RE = re.compile(r"(?i)\b(?:computer|host|machine|system)\s*names?\b|\bhostnames?\b|\brechnername")


def _relative_slash_paths(text: str, exts: Iterable[str]) -> list[tuple[str, int]]:
    """The relative forward-slash paths of ``text`` (_REL_SLASH_PATH_RE):
    one that ends in a segment keeps the longest run of that segment's words
    ending in a known extension; one without such a file ends at its last
    separator, and only when no name follows it there."""
    out: list[tuple[str, int]] = []
    for m in _REL_SLASH_PATH_RE.finditer(text):
        head, tail = m.group(1), m.group(2)
        if tail:
            words = tail.split(" ")
            keep = next((i for i in range(len(words), 0, -1)
                         if words[i - 1].rstrip(".").rsplit(".", 1)[-1].lower() in exts
                         and "." in words[i - 1].rstrip(".")), 0)
            if keep:
                out.append((head + " ".join(words[:keep]).rstrip("."), m.start()))
            continue
        if not re.match(r"\w", text[m.end():m.end() + 1]):
            out.append((head, m.start()))
    return out


def _extend_file_name(text: str, start: int) -> int:
    """A bare file name whose words carry spaces ("Operation 2nd Hand
    Smoke.pptx"): the start moves back over preceding capitalised or
    numeric words joined by single spaces, up to punctuation or a
    lower-case word."""
    pos = start
    while pos >= 2 and text[pos - 1] == " ":
        m = re.search(r"(?:^|(?<=[\s(\[\"“']))([A-Z0-9][\w'’-]*)$", text[:pos - 1])
        if not m:
            break
        pos = m.start(1)
    return pos


# A path separator, then at most one more word of the same segment, right
# before a position ("...\\Users\\" before "jdoe", "/Login " before "Data"). A
# segment of a Windows path often holds one space ("User Data", "Login
# Data"); prose after a path runs longer and is not caught.
_PATH_SEGMENT_TAIL_RE = re.compile(r"[\\/][\w.$-]*(?: [\w.$-]+)? ?$")


def _continues_path_segment(text: str, pos: int) -> bool:
    """Whether the value at ``pos`` is part of a path segment rather than
    prose."""
    return bool(_PATH_SEGMENT_TAIL_RE.search(text[max(0, pos - 64):pos]))


def values(text: str, kind: str, *, known_hosts: Iterable[str] = (), exclude: Iterable[str] = (),
           name_part: bool = False) -> list[tuple[str, int]]:
    """The values of ``kind`` in ``text``, each with its character offset,
    in text order. ``known_hosts`` are the case's host names (for the host
    kind): they lead the host values, except for a computer-name part
    (``name_part``), where a label the run chose counts only where the
    clause names it as the computer or host name; ``exclude`` are words
    that do not count as a value (the words of the question, for names and
    lists)."""
    text = str(text or "")
    out: list[tuple[str, int]] = []
    if kind == "ip":
        out += [(v, p) for v, p in _spans(_IPV4_RE, text) if _valid_ipv4(v)]
        out += [(v, p) for v, p in _spans(_IPV6_RE, text) if _valid_ipv6(v)]
    elif kind == "mac":
        for v, p in _spans(_MAC_RE, text):
            if len(v) == 12 and not re.search(r"[A-Fa-f]", v) and v.isdigit() and len(set(v)) <= 2:
                continue  # a run of digits is a count, not an address
            out.append((v, p))
    elif kind == "domain":
        from core.entities import domain_spans
        out += [(v.rstrip(";,.)]"), p) for v, p in _spans(_URL_RE, text)]
        out += domain_spans(text)
        # a NetBIOS domain or workgroup has no dots: it counts after its cue
        out += [(m.group(1), m.start(1)) for m in _NETBIOS_DOMAIN_RE.finditer(text)]
    elif kind == "email":
        out += list(_spans(_EMAIL_RE, text))
    elif kind == "account":
        out += [(f"{m.group(1)}\\{m.group(2)}", m.start()) for m in _DOMAIN_USER_RE.finditer(text)
                if not _continues_name_or_path(m.group(2), text[m.end():])]
        out += list(_spans(_SID_RE, text))
        # paired_quotes: one group per quote form, the one that matched holds the name
        out += [(m.group(m.lastindex), m.start(m.lastindex)) for m in _QUOTED_PRINCIPAL_RE.finditer(text)
                if m.group(m.lastindex).lower().split()[0].rstrip(".") not in _NOT_A_NAME]
        for m in _COPULA_PRINCIPAL_RE.finditer(text):
            grp = m.lastindex  # a quote pair's group, else "bare"
            if _LOCATION_NOUN_RE.search(text[m.start():m.start(grp)]):
                continue  # "the profile folder is X": X is a place, not an account
            name = _title_stop(m.group(grp).strip().rstrip(",;"))
            if name.lower().split()[0].rstrip(".") not in _NOT_A_NAME and not _SID_RE.fullmatch(name):
                out.append((name, m.start(grp)))
        out += [(v, p) for v, p in _spans(_RID_NAME_RE, text, 1)]
        for m in re.finditer(r"\b[A-Za-z][\w$-]{2,30}\b", text):
            tok = m.group(0)
            if tok.lower() not in _WELL_KNOWN_ACCOUNTS:
                continue
            # A well-known name counts when written as one: "Administrator",
            # "Guest", "SYSTEM"; the words "system" and "root" in prose are
            # not accounts.
            if tok.lower() in ("system", "root"):
                # "SYSTEM" is also a hive and "root" a folder: only written
                # as a principal ("account SYSTEM", "NT AUTHORITY\SYSTEM",
                # "as SYSTEM", "LocalSystem") does it count.
                if re.search(r"(?i)(?:account|user|authority\\|as|local)\s*" + re.escape(tok) + r"\b", text):
                    out.append((tok, m.start()))
            elif tok[0].isupper():
                out.append((tok, m.start()))
        # "user named X" / "account called X": X is the name. A bare token;
        # a quoted name is read whole by _QUOTED_PRINCIPAL_RE above, whose
        # reading comes first at the same offset.
        for m in re.finditer(r"(?i)\b(?:accounts?|users?|usernames?|profiles?|principals?|logins?)\s+"
                             r"(?:named|called|namens)\s+['\"‘’“”]?([A-Za-z][\w.$\\-]{1,63})", text):
            out.append((m.group(1), m.start(1)))
        try:
            from core.ioc_catalog import _NAMED_USER_RE, named_user, written_as_principal
            for m in _NAMED_USER_RE.finditer(text):
                tok, at = named_user(m)
                tok = tok.rstrip(".")             # a sentence-final stop is not part of the name
                if tok.lower() in ("named", "called", "namens") or tok.lower() in _NOT_A_NAME:
                    continue
                if written_as_principal(tok, text):
                    out.append((tok, at))
        except Exception:  # noqa: BLE001 - the catalog's readers are an aid, not a need
            pass
        # One principal named twice is one candidate carrying both, at the
        # name, in place of the bare SID and any other reading at the name's
        # offset. A generic word before the parenthesis ("the account
        # (S-1-...)") is no name; a well-known account keeps its name.
        def _generic(word: str) -> bool:
            w = word.split("\\")[-1].rstrip(".").lower()
            return w not in _WELL_KNOWN_ACCOUNTS and (w in _NOT_A_NAME or w in _NOT_A_PRINCIPAL)
        for m in _SID_APPOSITION_RE.finditer(text):
            name, sid = (m.group("name"), m.group("sid")) if m.group("name") else (m.group("name2"), m.group("sid2"))
            npos, spos = ((m.start("name"), m.start("sid")) if m.group("name")
                          else (m.start("name2"), m.start("sid2")))
            words = name.split()
            if len(words) == 2 and _generic(words[0]):
                # "The Administrator (S-1-...)": the name is the second word
                npos += name.index(words[1], len(words[0]))
                name = words[1]
            if _generic(name.split()[0]):
                continue
            out = [(v, p) for v, p in out if p not in (npos, spos)]
            out.append((f"{name} ({sid})", npos))
        # A folder or file name is not an account: "C:\\Users\\jdoe\\Desktop"
        # holds no "jdoe\\Desktop", nor "Default/Login Data" a user "Data".
        # A SID stays an account wherever it is written: a registry path
        # names the account by it (...\\ProfileList\\S-1-5-21-...-1001).
        out = [(v, p) for v, p in out if _SID_RE.fullmatch(v) or not _continues_path_segment(text, p)]
    elif kind == "host":
        known = {h.strip().lower() for h in known_hosts if h and h.strip()}
        out += [(v, p) for v, p in _spans(_HOSTLIKE_RE, text)
                if not _NODE_ID_RE.match(v) and not _NOT_HOST_RE.match(v)]
        out += [(v, p) for v, p in _spans(_UPPER_HYPHEN_HOST_RE, text)
                if re.search(r"\d", v) and not _NOT_HOST_RE.match(v)
                and not _MAC_RE.fullmatch(v) and not _VOLUME_SERIAL_RE.fullmatch(v)]
        out += [(v, p) for v, p in _spans(_UPPER_HOST_RE, text)
                if not _NODE_ID_RE.match(v) and not _NOT_HOST_RE.match(v) and not _HASH_RE.fullmatch(v)
                and len(v) >= 4 and sum(ch.isalpha() for ch in v) >= 2]
        out += [(v, p) for v, p in _spans(_FQDN_RE, text) if not _EMAIL_RE.search(v)]
        out = [(v, p) for v, p in out if v.upper() not in _TECH_TOKENS and not _NODE_ID_RE.match(v)]
        # A name inside a longer host name ("WS01" in "CORP-WS01", a host in
        # its FQDN) is a piece of that name, never another host.
        spans = [(p, p + len(v)) for v, p in out]
        out = [(v, p) for v, p in out
               if not any(a <= p and p + len(v) <= b and b - a > len(v) for a, b in spans)]
        if known:
            def _named_as_name(tok: str) -> bool:
                esc = re.escape(tok)
                return bool(re.search(r"(?i)\b(?:computer|host|machine|system)\s*names?\s*(?:is|was|:|=)?\s*"
                                      + esc + r"\b|\bhostnames?\s*(?:is|was|:|=)?\s*" + esc
                                      + r"\b|\bnamed\s+" + esc + r"\b", text))
            named = [(m.group(0), m.start()) for m in re.finditer(r"[\w.-]+", text)
                     if m.group(0).lower() in known and (not name_part or _named_as_name(m.group(0)))]
            out = named + [(v, p) for v, p in out if v.lower() not in known]
    elif kind == "path":
        try:
            from core.ioc_catalog import _KNOWN_FILE_EXT as _exts
        except Exception:  # noqa: BLE001
            _exts = frozenset()
        quoted = [(v, p) for v, p in _spans(_QUOTED_FILE_RE, text, 1)
                  if not _exts or v.rsplit(".", 1)[-1].lower() in _exts]
        taken = [(p, p + len(v)) for v, p in quoted]
        def _inside(pos: int) -> bool:
            return any(a <= pos < b for a, b in taken)
        out += quoted
        paths = [(v, p) for v, p in _spans(_WIN_PATH_RE, text) if not _inside(p)]
        paths += [(v, p) for v, p in _spans(_UNIX_PATH_RE, text) if not _inside(p)]
        taken += [(p, p + len(v)) for v, p in paths]
        paths += [(v, p) for v, p in _relative_slash_paths(text, _exts) if not _inside(p)]
        taken += [(p, p + len(v)) for v, p in paths]
        out += paths
        for v, p in _spans(_FILENAME_RE, text):
            if _inside(p) or _valid_ipv4(v) or _DOMAIN_RE.fullmatch(v):
                continue
            if _exts and v.rsplit(".", 1)[-1].lower() not in _exts:
                continue
            start = _extend_file_name(text, p)
            out.append((text[start:p] + v, start))
    elif kind == "hash":
        out += list(_spans(_HASH_RE, text))
    elif kind == "identifier":
        out += list(_spans(_GUID_RE, text))
        out += [(v, p) for v, p in _spans(_SERIAL_RE, text, 1)]
        out += list(_spans(_VOLUME_SERIAL_RE, text))
    elif kind == "datetime":
        hits = list(_spans(_ISO_DT_RE, text)) + list(_spans(_WORD_DATE_RE, text))
        # When a clause gives a time in UTC and one in a local zone, the
        # UTC one is the answer.
        utc = [(v, p) for v, p in hits if _UTC_MARK_RE.search(v)]
        out += utc + [(v, p) for v, p in hits if (v, p) not in utc]
    elif kind == "zone":
        out += list(_spans(_ZONE_RE, text))
    elif kind == "os":
        out += list(_spans(_OS_RE, text))
    elif kind == "count":
        out += list(_spans(_NUMBER_RE, text))
    elif kind == "name":
        skip = {w.lower() for w in exclude} | {h.lower() for h in known_hosts}
        for m in _NAME_RE.finditer(text):
            v = m.group(1) or m.group(0)
            if v.lower() in skip or len(v) < 2 or _valid_ipv4(v) or _NODE_ID_RE.match(v):
                continue
            if any(_REGISTRY_LABEL_RE.match(w) for w in v.split()):
                continue          # a registry value name or a hive name labels a value, it is not one
            if m.group(1) is None and m.start() == 0 and v.lower() in ("the", "a", "an", "on", "in", "at"):
                continue
            out.append((v, m.start()))
    elif kind == "list":
        for k in ("path", "ip", "email", "account", "host", "hash", "domain", "mac", "identifier", "datetime"):
            out += values(text, k, known_hosts=known_hosts)
        out += [(v, p) for v, p in _spans(_ARTIFACT_TOKEN_RE, text)]
    # de-duplicate by offset, keep text order, except that a host named as
    # the machine's name and a time given in UTC come first whatever their
    # offset, so a first-value choice prefers them
    known = {h.strip().lower() for h in known_hosts if h and h.strip()}

    def _rank(item: tuple[str, int]) -> tuple[int, int]:
        v, p = item
        first = ((kind == "host" and v.lower() in known)
                 or (kind == "datetime" and bool(_UTC_MARK_RE.search(v))))
        return (0 if first else 1, p)
    seen: set[int] = set()
    ordered: list[tuple[str, int]] = []
    for v, p in sorted(out, key=_rank):
        if p in seen:
            continue
        seen.add(p)
        ordered.append((v, p))
    return ordered


# ── binding ───────────────────────────────────────────────────────────────

_CLAUSE_SPLIT_RE = re.compile(r";\s+|:\s+|(?<=[.!?])\s+(?=[A-Z0-9\"'(])")


def paren_spans(text: str) -> list[tuple[int, int]]:
    """The (open, close) offsets of each matched "(...)" pair of ``text``,
    nested ones too. A bracket with no partner pairs with nothing."""
    stack: list[int] = []
    out: list[tuple[int, int]] = []
    for i, ch in enumerate(text):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            out.append((stack.pop(), i))
    return out


def clauses(text: str) -> list[tuple[str, int]]:
    """The clauses of ``text`` with their offsets: split at semicolons, at a
    colon followed by a space, and at sentence ends. A stop that closes a
    title, an initial or a common abbreviation ("Mr. Smith", "J. Doe",
    "approx. 5") is inside the clause, not its end. A bracketed aside
    belongs to the clause it stands in: no split inside a matched "(...)"
    pair, so "No connection by X (C:\\path; started ...) exists" stays one
    clause and its negation is read with its subject. An unclosed "("
    splits as plain text does."""
    from core.answer_synthesis import _ABBREVIATION_TAIL_RE
    text = str(text or "")
    out: list[tuple[str, int]] = []
    pos = 0
    asides = paren_spans(text) if "(" in text else ()
    for m in _CLAUSE_SPLIT_RE.finditer(text):
        if any(a < m.start() < b for a, b in asides):
            continue
        if m.group(0).strip() == "" and _ABBREVIATION_TAIL_RE.search(text[:m.start()]):
            continue
        piece = text[pos:m.start()]
        if piece.strip():
            out.append((piece, pos))
        pos = m.end()
    tail = text[pos:]
    if tail.strip():
        out.append((tail, pos))
    return out


def first_sentence_span(text: str) -> tuple[str, int]:
    try:
        from core.answer_synthesis import first_sentence
        first = first_sentence(str(text or ""))
    except Exception:  # noqa: BLE001
        first = str(text or "").split(". ", 1)[0]
    return first, 0


def _token_positions(text: str, words: set[str], core: set[str] | frozenset[str] = frozenset()) -> list[int]:
    out = []
    for m in re.finditer(r"[a-z0-9][a-z0-9._-]*", text.casefold()):
        tok = m.group(0).strip("._-")
        if len(tok) >= 2 and any(_same_word(q, tok, core) for q in words):
            out.append(m.start())
    return out


_ABSENT_RE = re.compile(r"(?i)\b(?:not (?:recorded|set|available|found|present|known|stated|determined|given)"
                        r"|unknown|none|n/a|nicht (?:vorhanden|gesetzt|bekannt|verf(?:ü|ue)gbar|ermittelt|angegeben)"
                        r"|unbekannt)\b")


def _denies(text: str, opening: bool = False) -> bool:
    """Whether ``text`` says the value is absent: an absence phrase or a
    negator anywhere in a label ("Install date not recorded:"), or among
    the opening words of a value clause ("not recorded, the account was
    created on ...")."""
    from core.ir_playbook import _NEGATORS
    head = " ".join(text.split()[:4]) if opening else text
    if _ABSENT_RE.search(head) or re.search(r"n't\b", head):
        return True
    return any(w in _NEGATORS for w in re.findall(r"[a-zäöüß]+", head.casefold()))


def _count_near_noun(clause: str, qual: set[str], hits: list[tuple[str, int]]) -> list[tuple[str, int]]:
    """A count is the number next to the counted noun (the qualifier), not
    a year or a record number elsewhere in the clause."""
    noun_positions = _token_positions(clause, qual) if qual else []
    if not noun_positions:
        return [h for h in hits if not re.fullmatch(r"(?:19|20)\d{2}", h[0])]
    out = []
    for v, p in hits:
        if re.fullmatch(r"(?:19|20)\d{2}", v):
            continue
        if any(abs(_token_index(clause, p) - _token_index(clause, n)) <= 3 for n in noun_positions):
            out.append((v, p))
    return out


def _token_index(text: str, offset: int) -> int:
    return len(re.findall(r"\S+", text[:offset]))


# A shortcut or metadata artifact is evidence about a file, not the file:
# for a path part it never wins over a non-shortcut path in the same clause.
_SHORTCUT_RE = re.compile(r"(?i)(?:\.(?:lnk|pf|url|customdestinations-ms|automaticdestinations-ms)$|thumbcache|thumbs\.db)")


def _shortcut(value: str) -> int:
    return 1 if _SHORTCUT_RE.search(value or "") else 0


def _nearness(clause: str, value_pos: int, qpos: list[int],
              value_len: int = 0, qual: set[str] = frozenset(),
              others: list[tuple[int, int]] = ()) -> tuple[int, int]:
    """How near a value sits to the part's qualifier words: a value that
    carries a qualifier word among its own words first (0, 0), then one
    whose own name merely starts with the word (0, 1), then a value after
    the qualifier ("NNTP server news.example.net"), then one ahead of it,
    each by token distance. A qualifier word inside another value of the
    clause is that value's name, not prose, and anchors no neighbour."""
    vi = _token_index(clause, value_pos)
    best = None
    stem = False
    for q in qpos:
        if value_len and value_pos <= q < value_pos + value_len:
            # A multi-word value ("Quarterly Plan.txt") starts before the
            # qualifier word it contains; read by its start alone it would
            # rank behind the next value in a list. Only a whole word is the
            # value's own: "RegisteredOwner" carries no word "registered".
            if _exact_word_at(clause, q, qual):
                return (0, 0)
            stem = True
            continue
        if any(a <= q < b for a, b in others if a != value_pos):
            continue
        qi = _token_index(clause, q)
        key = (0 if vi >= qi else 1, abs(vi - qi))
        if best is None or key < best:
            best = key
    if stem and (best is None or (0, 1) < best):
        return (0, 1)
    return best or ((0, 0) if not qpos else (2, 0))


def _exact_word_at(clause: str, pos: int, qual: set[str]) -> bool:
    """Whether the token at ``pos`` is one of the qualifier words itself (a
    file's extension set aside), not a longer name that starts with one."""
    m = re.match(r"[A-Za-z0-9._-]+", clause[pos:])
    tok = (m.group(0) if m else "").strip("._-").casefold()
    if re.search(r"\.[a-z0-9]{1,5}$", tok):
        tok = tok.rsplit(".", 1)[0]
    return bool(tok) and (tok in qual or any(_same_word(q, tok) and len(tok) <= len(q) + 2 for q in qual))


def _rank(kind: str, clause: str, value: str, pos: int, qpos: list[int], qual: set[str] = frozenset(),
          others: list[tuple[int, int]] = ()) -> tuple:
    """The order among a clause's values of one kind: for a path part a
    shortcut behind every real file, then nearness to the qualifier, then
    the fuller form ("C:\\Share\\Quarterly Plan.txt" over "Quarterly Plan.txt"
    when both carry the qualifier word). ``others`` are the spans of every
    value of the kind in the clause."""
    if kind == "path":
        return (_shortcut(value), _nearness(clause, pos, qpos, len(value), qual, others), -len(value))
    return (0, _nearness(clause, pos, qpos, len(value), qual, others))


# Values listed together: only a comma or semicolon and a conjunction stand
# between two of them ("a, b and c"); ", but not" or any other word ends the
# list.
_LISTED_RE = re.compile(r"(?i)^\s*[,;]?\s*(?:(?:and|or|und|oder|sowie|&)\s+)?$")


def _listed_with(value: str, clause: str, hits: list[tuple[str, int]], qpos: list[int], kind: str) -> str:
    """``value`` with the values of its kind the clause lists together with
    it, in text order, for a part that asks for several. When values of the
    list carry a qualifier word themselves and ``value`` is one of them,
    only those count: "the plan documents" is Plans.docx and plan_final.pdf,
    never the notes.txt listed between them."""
    hits = sorted(hits, key=lambda h: h[1])
    at = next((k for k, h in enumerate(hits) if h[0] == value), None)
    if at is None:
        return value

    def joined(a: tuple[str, int], b: tuple[str, int]) -> bool:
        return bool(_LISTED_RE.match(re.sub(r"[\"'“”‘’`]", "", clause[a[1] + len(a[0]):b[1]])))
    lo = hi = at
    while lo > 0 and joined(hits[lo - 1], hits[lo]):
        lo -= 1
    while hi + 1 < len(hits) and joined(hits[hi], hits[hi + 1]):
        hi += 1
    run = hits[lo:hi + 1]
    own = [h for h in run if any(h[1] <= q < h[1] + len(h[0]) for q in qpos)]
    keep = own if any(h[0] == value for h in own) else run
    return ", ".join(v for v, _c in _distinct([(v, clause) for v, _p in keep], kind))


def _distinct(hits: list[tuple[str, str]], kind: str) -> list[tuple[str, str]]:
    """The values among ``hits`` the part could mean, after the kind's own
    preferences: a file over a shortcut to it, a UTC time over its local
    twin. A host's known-first order is not one: it would put a victim's
    host first for "the attacker's host"."""
    if kind == "path" and any(not _shortcut(v) for v, _c in hits):
        hits = [(v, c) for v, c in hits if not _shortcut(v)]
    if kind == "datetime" and any(_UTC_MARK_RE.search(v) for v, _c in hits):
        hits = [(v, c) for v, c in hits if _UTC_MARK_RE.search(v)]
    seen: dict[str, tuple[str, str]] = {}
    for v, c in hits:
        seen.setdefault(v.lower(), (v, c))
    return list(seen.values())


def explicit_candidates(part_text: str, kind: str, statement: str, *, question: str = "",
                        known_hosts: Iterable[str] = (), prefer: Iterable[str] = (),
                        why: list[str] | None = None) -> list[str]:
    """The values of the part's kind a belief named for it states when the
    binder binds none of them: no clause carries the part's words and more
    than one could be meant, or the clause that carries them ties them to
    no single value (``why`` then gains bind's reason). What a refusal names
    so the analyst can say which. Empty otherwise."""
    found: list[str] = []
    value, _clause = bind(part_text, kind, statement, question=question, known_hosts=known_hosts,
                          explicit=True, prefer=prefer, candidates=found, why=why)
    return [] if value else found


def file_class_named(part_text: str) -> str:
    """The file class a part's head noun names ("an executable", "the log
    file"), "" for none. Only the head before a relative or prepositional
    tail counts: "the log of the executable" asks for a log."""
    from core.entities import FILE_CLASS_NOUNS
    head = _TAIL_RE.sub("", _RELATIVE_TAIL_RE.sub("", " ".join(str(part_text or "").split())))
    return next((FILE_CLASS_NOUNS[w] for w in re.findall(r"[a-z]+", head.casefold())
                 if w in FILE_CLASS_NOUNS), "")


# A clock time with no date of its own ("18:44:24", "17:02 UTC"): the shape
# of a time of day, and what may join it to the date it belongs to. Closed
# grammar of English and German time expressions, no case knowledge.
# core.incident_window._TIME_RE reads the same date-then-time joins.
_BARE_CLOCK_RE = re.compile(r"(?<![\d:.\-])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?![\d:])"
                            r"(?:\s?(?:Z\b|UTC\b|GMT\b|[+-](?:0\d|1[0-4]):?[0-5]\d\b))?")
_TWIN_GAP_RE = re.compile(r"\s*[(/]\s*")
_DATE_THEN_TIME_RE = re.compile(r"(?i)\s*(?:,|at|um|\(|/)?\s*")
_TIME_THEN_DATE_RE = re.compile(r"(?i)\s*(?:,|on|am)?\s*")
# The label grammar of the binder (closed word classes of English and
# German, no case knowledge): a copula or an article between a part's word
# and its value, and the prepositions that join a label to a time or a
# place ("the logon at <time>", "the C2 at <address>").
_COPULAS = frozenset("is was are were ist war sind waren".split())
_LABEL_JOIN = frozenset("a an the at on um am".split())
# The prepositions that place a time ("began at <time>", "am <date>") and
# those that set it in relation to another time or party ("from A to B",
# "after the staging at B"): a time right after a placing one is the time
# of the part's event when no relating one stands between the part's word
# and it. Closed word classes of English and German, no case knowledge.
_TIME_PLACING = frozenset("at on um am".split())
_TIME_RELATING = frozenset("from to between until till before after since von bis zwischen nach vor seit".split())
# The nouns among _KIND_WORDS: what may stand between a part's word and the
# value it labels ("the C2 IP address <value>"). The function and question
# words of that set are grammar, not kinds, and label nothing: "the C2 and
# <value>" or "the C2 with <value>" names a second party, not the C2.
_KIND_NOUNS = _KIND_WORDS - frozenset("who which list all the and with its any whether what type when many".split())


def is_bare_clock(value: str) -> bool:
    """Whether ``value`` is a clock time with no date ("18:44:24 UTC")."""
    return bool(_BARE_CLOCK_RE.fullmatch(str(value or "").strip()))


def _bare_clocks(text: str) -> list[tuple[str, int]]:
    """The clock times ``text`` gives apart from its dated times, with their
    offsets. A clock belongs to a dated time by position alone and is then
    no time of its own: in "(" or after "/" right behind a dated time that
    has a clock (its twin in another zone), right behind a date-only value
    after ",", "at", "um", "(" or "/", or right before one after ",", "on"
    or "am" (that date's own time). A zone word never decides. Ceiling: a
    duration written like a clock ("02:19:00") reads as one."""
    dated = list(_spans(_ISO_DT_RE, text)) + list(_spans(_WORD_DATE_RE, text))
    out: list[tuple[str, int]] = []
    for m in _BARE_CLOCK_RE.finditer(text):
        s, e = m.start(), m.end()
        if any(p <= s < p + len(v) for v, p in dated):
            continue
        owned = any(
            (p + len(v) <= s and (_TWIN_GAP_RE if ":" in v else _DATE_THEN_TIME_RE).fullmatch(text[p + len(v):s]))
            or (":" not in v and e <= p and _TIME_THEN_DATE_RE.fullmatch(text[e:p]))
            for v, p in dated)
        if not owned:
            out.append((m.group(0), s))
    return out


def bind(part_text: str, kind: str, statement: str, *, question: str = "",
         known_hosts: Iterable[str] = (), explicit: bool = False,
         prefer: Iterable[str] = (),
         candidates: list[str] | None = None,
         why: list[str] | None = None) -> tuple[str | None, str]:
    """The value of ``kind`` in ``statement`` that answers the part, with
    the clause it came from, or ``(None, "")``.

    With a qualifier (the part's words beyond its kind), the value must come
    from a clause that carries the qualifier. Among several values of an
    exact kind in that clause, the nearest one by token distance is taken
    only when the clause's wording labels it with the part's words
    (``settle``); otherwise the binder binds none: "from A to B" names two
    parties of one relation, and distance cannot say which one a part asks
    for. Without a qualifier the value must sit in the statement's first
    sentence. A part that asks for several values of an exact kind
    (``asks_many``) takes the values listed together with that one, joined
    by ", ".

    A clock with no date (``_bare_clocks``) is never bound: no date is
    guessed for it. Beside a dated time it is a second time the part could
    mean, and a clause that carries the part's words with only a clock
    states the part's time without its day, so no other clause's dated time
    answers.

    ``candidates`` gains the values an abstention left unbound, and ``why``
    its reason when a clause carries the part's words: "untied" (the
    wording ties them to no single value there) or "clock" (the clause
    gives only a time with no date). Neither is filled when no clause
    carries them.

    ``prefer`` holds the values the belief itself types as indicators of
    this kind. Within the clause a path settles on, a preferred value ranks
    before any other, whatever the word distance: "a channel from HOST
    (10.0.0.5) to 203.0.113.9" names two addresses, and the analyst's typed
    indicator says which one the belief is about. Which clause answers is
    decided as before.
    """
    if kind not in VALUE_TYPES:
        return None, ""
    statement = str(statement or "")
    preferred = {str(v).strip().lower() for v in prefer if str(v).strip()}

    def untyped(value: str) -> bool:
        # A principal read with its SID ("jane.doe (S-1-...)") is typed when
        # either half is.
        keys = {value.lower()}
        merged = re.fullmatch(r"(.+) \((S-1-[\d-]+)\)", value)
        if merged:
            keys |= {merged.group(1).lower(), merged.group(2).lower()}
        return not (keys & preferred)

    qual = qualifier(part_text)
    core = _tokens(part_text)
    # A path part that names a file class ("an executable") takes no value
    # of another class, and its class word is checked on the value rather
    # than looked for in the clause. A value of no class (no extension, an
    # unlisted one) stays a candidate: a staging name (update.tmp) or a
    # masquerading one (holiday.jpg) is how an executable is often named. It
    # yields only to a value of the class itself in the same text, so "pic1.jpg
    # and tool.exe" answers "an executable" with tool.exe. Only "executable",
    # "binary" and "document" make a part a path part on their own (type_for); "script",
    # "archive" and "log" name a class beside a path word ("the log file").
    from core.entities import FILE_CLASS_NOUNS, file_class_of
    cls = file_class_named(part_text) if kind == "path" else ""
    if cls:
        qual = {w for w in qual if FILE_CLASS_NOUNS.get(w) != cls}
    exclude = set(re.findall(r"[\w'’.-]+", question or "")) | set(re.findall(r"[\w'’.-]+", part_text or ""))
    name_part = kind == "host" and bool(_NAME_PART_RE.search(part_text or ""))
    many = kind in STRONG_TYPES and asks_many(str(part_text or ""))

    def values(text, kind, **kw):   # noqa: F811 - the module's values, narrowed for the part
        hits = _values(text, kind, **kw)
        hits = [h for h in hits if not cls or file_class_of(h[0]) in ("", cls)]
        own = [h for h in hits if cls and file_class_of(h[0]) == cls]
        return own or hits

    def abstain(found: Iterable[str], reason: str = "") -> tuple[None, str]:
        if candidates is not None:
            candidates.extend(v for v in found if v not in candidates)
        if why is not None and reason and reason not in why:
            why.append(reason)
        return None, ""

    # The part's own words beside its qualifier and kind ("to" in "lateral
    # movement to another host"): they join a label to its value as the
    # part itself does. They come from the part, from no list.
    own_words = set(re.findall(r"[a-zäöüß0-9-]+", str(part_text or "").casefold())) - qual - _KIND_WORDS

    def clocks_in(text: str) -> list[str]:
        return [v for v, _p in _bare_clocks(text)] if kind == "datetime" and not many else []

    def settle(clause: str, hits: list[tuple[str, int]]) -> tuple[str, int] | None:
        """The value of a clause that carries the part's words: the best by
        rank when it is the only one the part could mean, or when the
        wording labels it. Labelled is a value whose own name carries a
        part word, one right after a colon whose label segment carries a
        part word and no other value and that stands alone in its own
        segment (up to a comma or semicolon, brackets inside: "Lateral
        movement: A (10.0.0.5) -> B" names two parties), or one after a part
        word with only kind nouns, the part's own words, an article, a label
        preposition or a copula between them (no bracket, comma, semicolon,
        label colon or other value). A copula labels nothing when a relative
        word stands before the part word ("the host that reached the C2 was
        X" says X of the host), or between them after another word than a
        kind noun or the part's own ("the C2 contacted the host which was
        X"; "the C2 server which was X" labels X). A time right after a
        placing preposition is labelled when
        no relating one stands between ("the activity began at X", not
        "the activity after the logon at X"). Otherwise None, the values
        named as candidates."""
        qpos = _token_positions(clause, qual, core)
        spans = [(p, p + len(v)) for v, p in hits]

        def rk(h: tuple[str, int]) -> tuple:
            return (untyped(h[0]), _rank(kind, clause, h[0], h[1], qpos, qual, spans))
        best = min(hits, key=rk)
        if many or kind not in STRONG_TYPES or kind == "count":
            return best
        pool = [h for h in hits if untyped(h[0]) == untyped(best[0])]
        rivals = [v for v, _c in _distinct([(h[0], clause) for h in pool], kind) if v.lower() != best[0].lower()]
        if untyped(best[0]):
            rivals += clocks_in(clause)
        if not rivals:
            return best
        start = best[1]
        if not any(rk(h) == rk(best) and h[0].lower() != best[0].lower() for h in pool):
            if any(start <= q < start + len(best[0]) for q in qpos):
                return best
            colon = re.search(r":\s*$", clause[:start])
            if colon and any(q < colon.start() for q in qpos) and not any(a < colon.start() for a, _b in spans) \
                    and not clocks_in(clause[:colon.start()]):
                end = start + len(best[0])
                stop = re.search(r"[,;]", clause[end:])
                segment = clause[end:end + stop.start()] if stop else clause[end:]
                if not any(end <= a < end + len(segment) for a, _b in spans) and not clocks_in(segment):
                    return best
            before = [q for q in qpos if q < start and not any(a <= q < b for a, b in spans)]
            if before:
                q = max(before)
                word = re.match(r"[\w.'’-]+", clause[q:])
                between = clause[q + len(word.group(0)) if word else q:start]
                toks = re.findall(r"[a-zäöüß0-9-]+", between.casefold())
                relative = bool(_RELATIVIZER & set(re.findall(r"[a-z]+", clause[:q].casefold())))
                joins = _KIND_NOUNS | _LABEL_JOIN | own_words | (frozenset() if relative else _COPULAS)
                # A copula after a relative word between them states the
                # value of the noun the relative clause opens on: the
                # part's own ("the C2 server which was X") only when kind
                # nouns and the part's words alone stand before the
                # relative word, not another ("the C2 contacted the host
                # which was X"). "whose", "where" and "whom" open on another
                # noun (the possessed one, a place, an object), never the part's.
                rel = [i for i, t in enumerate(toks) if t in _RELATIVIZER]
                stated = not relative and bool(toks) and toks[-1] in _COPULAS \
                    and all(t in _KIND_NOUNS | own_words for t in toks[:rel[-1] if rel else 0]) \
                    and not (rel and toks[rel[-1]] in ("whose", "where", "whom"))
                placed = kind == "datetime" and bool(toks) and toks[-1] in _TIME_PLACING \
                    and not set(toks) & _TIME_RELATING
                # ":\s", not ":": a path ("C:\...") is no label colon.
                if not re.search(r"[()\[\];,]|:\s", between) and not any(q < a < start for a, _b in spans) \
                        and not clocks_in(between) and (all(t in joins for t in toks) or stated or placed):
                    return best
        abstain([best[0]] + rivals, "untied")
        return None

    def widen(value: str, clause: str) -> str:
        if not many:
            return value
        return _listed_with(value, clause,
                            values(clause, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part),
                            _token_positions(clause, qual, core), kind)

    if explicit:
        # The analyst named the belief for this part: a value of the kind
        # suffices, the one nearest a qualifier word where a clause has one.
        from core.answer_synthesis import ABSENCE, GAP, classify_statement
        if qual:
            pieces = clauses(statement)
            # The clause that carries most of the part's words is read first
            # (statement order among equals): "Activity began ...; the last
            # activity was ..." answers "last activity" from its second.
            for i, (clause, off) in sorted(enumerate(pieces),
                                           key=lambda x: -_overlap(qual, _tokens(x[1][0]), core)):
                if _overlap(qual, _tokens(clause), core):
                    hits = values(clause, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
                    if hits:
                        best_hit = settle(clause, hits)
                        if best_hit is None:
                            return None, ""
                        return widen(best_hit[0], clause), clause
                    if clocks_in(clause):
                        return abstain(clocks_in(clause), "clock")
                    if _ABSENT_RE.search(clause) or classify_statement(clause) in (GAP, ABSENCE):
                        # The clause that carries the part's words says its
                        # value is not there ("the C2 IP could not be
                        # established"): another clause's value is no answer.
                        # A negator about something else ("the attacker's host
                        # was not a domain member") says nothing of the value.
                        return None, ""
                    if i + 1 < len(pieces) and ":" in statement[off + len(clause):pieces[i + 1][1]] \
                            and not _denies(clause) and not _denies(pieces[i + 1][0], opening=True):
                        # The label form ("Last activity on CORP-WS01: <time>,
                        # ..."): the clause after the colon is the label's.
                        joined = statement[off:pieces[i + 1][1] + len(pieces[i + 1][0])]
                        hits = values(joined, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
                        if hits:
                            best_hit = settle(joined, hits)
                            if best_hit is None:
                                return None, ""
                            return widen(best_hit[0], joined), joined
        ordered: list[tuple[str, str]] = []
        for clause, off in clauses(statement):
            hits = values(clause, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
            if kind == "count":
                hits = _count_near_noun(clause, qual, hits)
            if kind == "path":
                hits = sorted(hits, key=lambda h: (_shortcut(h[0]), h[1]))
            ordered += [(v, clause) for v, _p in sorted(hits, key=lambda h: untyped(h[0]))]
        if cls:
            # The class preference holds over the whole statement, not one
            # clause at a time: "stored pic1.jpg ...; tool.exe was requested"
            # answers "an executable" with tool.exe, whichever clause comes
            # first. A no-class name stands only when no value of the class
            # is stated anywhere.
            own = [x for x in ordered if file_class_of(x[0]) == cls]
            ordered = own or ordered
        if not ordered:
            return None, ""
        if not qual or kind not in STRONG_TYPES:
            return widen(*ordered[0]), ordered[0][1]
        # A qualifier no clause carries: the one value the statement states
        # (or its one typed value) answers. With several the binder could only
        # guess which one the part asks for, a victim's host for "the
        # attacker's host", so it binds none; the refusal names them. A name
        # or a list item is shown through the belief's headline, not printed
        # as the answer, so its first value stands.
        typed = [h for h in ordered if not untyped(h[0])]
        choice = _distinct(typed or ordered, kind)
        clocks = [] if typed else clocks_in(statement)
        if len(choice) == 1 and not clocks:
            return choice[0]
        return abstain([v for v, _c in choice] + clocks)
    if not qual:
        sentence, off = first_sentence_span(statement)
        hits = values(sentence, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
        if kind == "count":
            hits = _count_near_noun(sentence, set(), hits)
        if kind == "path":
            hits = sorted(hits, key=lambda h: (_shortcut(h[0]), h[1]))
        hits = sorted(hits, key=lambda h: untyped(h[0]))
        return (widen(hits[0][0], sentence), sentence) if hits else (None, "")
    # A short qualifier must be carried whole ("initial activity" is not
    # "last activity"); a long one at least half.
    need = len(qual) if len(qual) <= 2 else (len(qual) + 1) // 2
    best: tuple | None = None   # (-overlap, nearness, value, clause)
    read: dict[str, list[tuple[str, int]]] = {}    # clause -> its values of the kind
    clocked: list[tuple[int, list[str]]] = []      # (overlap, clocks) of a clause with only a clock

    def consider(overlap: int, clause: str, hits: list[tuple[str, int]]) -> None:
        nonlocal best
        read[clause] = hits
        qpos = _token_positions(clause, qual, core)
        spans = [(p, p + len(v)) for v, p in hits]
        for v, p in hits:
            cand = (-overlap, (untyped(v), _rank(kind, clause, v, p, qpos, qual, spans)), v, clause)
            if best is None or cand[:2] < best[:2]:
                best = cand

    parts = clauses(statement)
    labels: list[tuple[int, str]] = []
    for i, (clause, off) in enumerate(parts):
        overlap = _overlap(qual, _tokens(clause), core)
        if overlap < need:
            continue
        hits = values(clause, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
        if kind == "count":
            hits = _count_near_noun(clause, qual, hits)
        if hits:
            consider(overlap, clause, hits)
        elif clocks_in(clause):
            clocked.append((overlap, clocks_in(clause)))
        elif i + 1 < len(parts) and ":" in statement[off + len(clause):parts[i + 1][1]]:
            following = parts[i + 1][0]
            # A label that denies the value ("Install date not recorded:")
            # or a value clause that opens by denying it ("not recorded,
            # the account was created on ...") answers nothing.
            if _denies(clause) or _denies(following, opening=True):
                continue
            labels.append((overlap, statement[off:parts[i + 1][1] + len(following)]))
    if best is None:
        # "RegisteredOwner: Jane Roe": a label clause that names the part
        # without a value of the kind is answered by the clause after its
        # colon, the value nearest the label first. A value beside the
        # qualifier in its own clause is the stronger binding and is taken
        # before any label.
        for overlap, joined in labels:
            hits = values(joined, kind, known_hosts=known_hosts, exclude=exclude, name_part=name_part)
            if kind == "count":
                hits = _count_near_noun(joined, qual, hits)
            if hits:
                consider(overlap, joined, hits)
    # A clause that carries the part's words with only a clock, at an
    # overlap no value clause exceeds: the part's time is stated without
    # its day, and another clause's dated time is no answer.
    undated = [v for overlap, found in clocked if best is None or overlap >= -best[0] for v in found]
    if undated:
        return abstain(undated, "clock")
    if best is None:
        return None, ""
    got = settle(best[3], read[best[3]])
    if got is None:
        return None, ""
    return widen(got[0], best[3]), best[3]


_values = values

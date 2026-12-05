"""A sentence that counts machines ("on all five hosts", "both systems",
"three workstations") rests on one sighting per counted host.

The count is the analyst's scope over the case's hosts; nothing else checks
it against what the cited calls read. A host is sighted by a sentence
(``sightings``, one function for record_finding and the conclusion door):

(a) a cited evidence call whose read stamp (citation_support.call_read_hosts)
    is one case label sights that label: the set claim_graph.claim_hosts
    renders, the own host included;
(b) a printed row of a cited evidence call that holds a term of the sentence
    (a strong entity value, an identifier-shaped name; never a plain word, a
    count word or digit, or a case label) sights the host of a trace
    search's hit and every case label the row names, never the claim's own
    host by its label unless the sentence lists it with its count (a log of
    one host recording another names it; its own host it rarely prints, and
    route (a) covers its own read). A minute
    alone binds no row: a super-timeline prints one on every host. The files
    the call was asked to read bind nothing (a grep pointed at a file is no
    sighting of that file);
(c) every printed row of a selective search (universal_from_truncated
    ._selective_search) whose pattern arguments (core.work_order
    ._PATTERN_KEYS, never the path) hold such a term sights as in (b).

The sentence also lists hosts with its count: each case label it lists
right after the count's head ("two hosts, CORP-WS04 and CORP-WS05") or
right before "are/were the N <head>" must be sighted, the claim's own host
too (record_finding files a sentence under the one label it names, so an
exempt own host would pass "three hosts including CORP-WS04" unsighted);
a listed own host is sighted by its label in a term row like any listed
label. A label the sentence names in another role (a source, a
destination, the own host it does not list) adds its sighting and demands
none. A machine listed after the head that is no case label (a
host-shaped name, an address, mapped to its label through core.own_assets
when the case binds it) counts when a cited row spells it. Grounded when
the sighted labels and row-spelled machines reach the count and every
listed label is sighted.

The count grammar is a closed, general English and German vocabulary
(lexical, no case knowledge): machine heads (hosts, machines, workstations,
endpoints, computers, domain controllers), heads that are machines only bare
or with a machine modifier (systems, servers, devices, clients), outside
modifiers that make the head a peer (remote, external, ...); quantifiers
all/every/each (the case's labels, only over a bare head: one followed by
the clause's end, a verb, or a tail that names the whole case; a following
determiner, pronoun, noun or preposition restricts it), both (2), several
and its kin (2), numbers and number words (core.answer_values.NUMBER_WORDS),
partitives ("two of the five hosts" = 2, "3 out of 5 hosts" = 3; a first
number above the second is no partitive) and bounds (at least N = N, more
than N = N+1, at most N not judged). Digits right after a capitalised word
are part of a name, not a count ("Windows 10 hosts", "Server 2019
servers"), except after a sentence-first function word ("On 3 hosts").

Not judged: a prescription (is_prescription); a count in a clause that
negates or states an absence (not, n't, never, no, none, neither/nor,
lack, missing, absent, unable, nicht, kein, nie, weder, fehl-; the absence
rules judge "None of the five hosts shows X"; an absence in another clause
of the sentence leaves the count judged); the total a sentence restricts:
a count after of/out of/among/von/unter/aus fronted at its clause's start
("Of the five hosts, only CORP-WS04 ...", "..., and of the five hosts
searched the other four ...") or after of/among/across/over/von/unter/aus/über in
a sentence (clauses a ";" joins included) holding a restriction word that
is not the count's own ("A search across all five hosts found it only on
CORP-WS04"), since a search's coverage does not show in its rows; a
search's coverage, restriction word or none: the object of a search verb
("searched all five hosts"), its scope across its particle and an
identifier object ("upd.ps1 was searched for on all five hosts",
"searched for upd.ps1 on all five hosts"; by/from make the hosts the
act's agent or source, and the count stays judged), the subject of a
passive one ("All five hosts were searched"; an active perfect, "All
five hosts have queried X", is judged), a German count before a search
participle in its clause ("alle fünf Rechner auf X durchsucht"); a
bracketed group, a spaced-dash pair or a comma-closed run of host-shaped
names right after the head is the count's apposition ("All five hosts
(CORP-DC01, ...) were searched", "the other four hosts - ... - lack
it"), so the predicate and the clause are read past it; a count under two; a count above the case's labels (a tally of
machines a log recorded, "logons from 40 workstations"); a case of fewer
than two labels; a case in which no evidence call of the trace carries a
read stamp, and a sentence whose sightings fall short while a cited
evidence call is unplaceable (it printed output, is no trace search and
provenance places no host behind it: an extracted copy without the
contents index): a refusal there has a remedy no citation can meet.

Ceilings: one modifier word before the head; a count-free enumeration of
unsighted labels is not judged (the Hosts cell shows sightings); answers
that count hosts are not judged; "all hosts" counts every label outside
forensic_citation.NON_HOST_LABELS, evidence labels that are no machine
included; route (a) takes any single-host read, whether it is about the
sentence is lineage_relevance's question; a name every host prints (a
system binary, a log name) in a multi-host listing sights each host whose
row holds it; a machine enumerated before the count counts only as a case
label, unless the count is demonstrative ("those three workstations"):
its members are then the nearest run of exactly N machines the
description names together before it, a label among them demanded as a
listed one, a no-label name counted where a cited row spells it; members
named apart ("WKS-0114 and WKS-0115 ... and WKS-0116") make it a plain
count; a letters-only machine name counts only as a case label; a JSON
summary result whose printed rows do not read binds no row; a verb that is
not on the short list below reads as a restriction (the count is then not
judged); a negation anywhere in the count's clause leaves the count
unjudged ("three hosts that had not been patched"); a restriction word
anywhere in the sentence frees a count after a scope preposition; a list
after a verb ("Two hosts ran it: CORP-WS04 and CORP-WS05") is another
role, so it demands nothing; digits after a capitalised word mid-sentence
are never a count ("In March 3 hosts ..."); a coverage count is not
checked against what the search covered, and an actor's search ("the
attacker scanned five hosts") or a later search participle in a German
count's clause frees the count too, while "queried" and "checked" read
as a search across a particle only with "for" ("upd.ps1 was checked for
on five hosts"; "evil.example.com was queried on five hosts" is judged,
and so is "the Run key was checked on five hosts"); a plain noun
or a second verb between a search verb and the count ("searched the
registry of all five hosts", "searched for and found X on all five
hosts") keeps it judged. The calls judged are the cited, linked and located ones at gate
time: the locate after the gates may stamp more, so the report's Hosts cell
can show more hosts than the gate sighted.
"""
from __future__ import annotations

import re

from core.answer_values import NUMBER_WORDS

GATE = "host_count_grounding"

# Heads (lexical vocabulary, English and German; a German plural that is
# its singular stands in both sets).
_PLAIN_PL = frozenset({
    "hosts", "machines", "workstations", "endpoints", "computers",
    "rechner", "rechnern", "maschinen", "endpunkte", "endpunkten", "arbeitsstationen",
    "computer", "computern", "domänencontroller", "domänencontrollern"})
_PLAIN_SG = frozenset({
    "host", "machine", "workstation", "endpoint", "computer",
    "rechner", "maschine", "endpunkt", "arbeitsstation", "domänencontroller"})
_AMBIG_PL = frozenset({"systems", "servers", "devices", "clients", "systeme", "systemen", "server", "servern",
                       "geräte", "geräten"})
_AMBIG_SG = frozenset({"system", "server", "device", "client", "gerät"})
# A modifier under which an ambiguous head is a machine.
_MACHINE_MOD = frozenset({
    "affected", "compromised", "infected", "encrypted", "examined", "imaged", "searched", "remaining", "other",
    "additional", "distinct", "windows", "linux", "member", "internal", "known", "impacted", "victim", "domain",
    "betroffene", "betroffenen", "kompromittierte", "kompromittierten", "infizierte", "infizierten",
    "verschlüsselte", "verschlüsselten", "untersuchte", "untersuchten", "übrigen", "anderen", "andere",
    "weitere", "weiteren", "interne", "internen", "bekannte", "bekannten"})
# A modifier that makes the head a peer, not a case host.
_OUTSIDE = frozenset({
    "remote", "external", "outside", "foreign", "public", "internet", "destination", "unknown", "attacker",
    "c2", "virtual", "peer", "entfernte", "entfernten", "externe", "externen", "fremde", "fremden",
    "öffentliche", "öffentlichen", "unbekannte", "unbekannten", "virtuelle", "virtuellen"})
_TOTAL = frozenset({"all", "alle", "allen", "sämtliche", "sämtlichen"})
_EVERY = frozenset({"every", "each", "jede", "jeder", "jedes", "jedem", "jeden"})
_BOTH = frozenset({"both", "beide", "beiden"})
_SEVERAL = frozenset({"several", "multiple", "many", "numerous", "various", "mehrere", "mehreren", "zahlreiche",
                      "zahlreichen", "verschiedene", "verschiedenen"})
_DET = frozenset({"the", "these", "those", "die", "der", "den", "diese", "diesen"})
_OF = frozenset({"of", "von"})
# Bounds before a number: not judged / N / N + 1.
_UPPER = (("up", "to"), ("at", "most"), ("fewer", "than"), ("less", "than"), ("no", "more", "than"),
          ("bis", "zu"), ("höchstens",), ("weniger", "als"))
_LOWER = (("at", "least"), ("mindestens",))
_ABOVE = (("more", "than"), ("over",), ("mehr", "als"))
# What may follow a bare head: the clause's end, a conjunction, an
# auxiliary or a listed verb, a past form not followed by its agent, or the
# tail that names the whole case.
_CONJ = frozenset({"and", "or", "but", "while", "whereas", "nor", "und", "oder", "aber", "sowie", "während"})
_AUX = frozenset({
    "was", "were", "is", "are", "has", "have", "had", "did", "does", "do", "can", "could", "would", "will",
    "may", "might", "must", "should", "shall", "been", "being",
    "show", "showed", "contain", "hold", "held", "carry", "ran", "run", "saw", "sent", "got", "wrote", "began",
    "lack", "share", "list", "log", "record", "report", "use", "store", "kept", "keep",
    "wurde", "wurden", "ist", "sind", "hat", "haben", "hatte", "hatten", "war", "waren", "wird", "werden",
    "kann", "können", "muss", "müssen", "zeigt", "zeigen", "zeigte", "zeigten", "lief", "liefen"})
_AGENT = frozenset({"by", "von", "durch"})
_WHOLE = frozenset({"case", "estate", "environment", "network", "domain", "organisation", "organization",
                    "fleet", "enterprise", "company", "falls", "fall", "umgebung", "netzwerk", "netzwerks",
                    "netzes", "domäne", "unternehmens"})
_WHOLE_LEAD = frozenset({"of", "in", "on", "across", "throughout", "im", "der", "des", "dem"})
_WHOLE_FILL = frozenset({"the", "whole", "entire", "der", "die", "das", "dem", "des", "ganzen", "gesamten"})
_DE_RESTRICT = frozenset({"der", "die", "das", "den", "dem", "des", "mit", "außer", "in", "im", "auf", "von", "aus",
                          "bei", "ohne", "unter", "über", "welche", "welcher", "denen", "deren", "dessen", "ein",
                          "eine", "einem", "einer", "außerhalb"})
_DE_HEADS = frozenset({"rechner", "rechnern", "maschinen", "maschine", "endpunkte", "endpunkten", "endpunkt",
                       "arbeitsstationen", "arbeitsstation", "domänencontroller", "domänencontrollern",
                       "systeme", "systemen", "servern", "geräte", "geräten", "gerät", "computern"})
_ENUM_JOIN = frozenset({"and", "or", "und", "oder", "including", "namely", "incl", "viz", "darunter", "nämlich",
                        "einschließlich", "sowie"})
# A clause that negates or states an absence (lexical; "without" and
# "ohne" are no negation of the count: "ran without errors on two hosts").
_NEGATION_RE = re.compile(
    r"(?i)\b(?:not|cannot|never|no|none|neither|nor|nobody|nothing|lack\w*|missing|absent|unable|"
    r"nicht|kein\w*|nie|niemals|weder|fehl\w*)\b|n['’]t\b")
# A negated focus word: it denies the restriction, not the predicate, so
# "not only CORP-WS04 ran it (also the other four hosts)" asserts the four
# (English and German lexical knowledge). The restriction participles count
# only with their "to"; "not restricted on four hosts" stays a negation.
# Limit: a split form ("did not run only on", "nicht auf X beschränkt")
# keeps the clause's negation.
_FOCUS_RE = re.compile(
    r"(?i)(?:\bnot|n['’]t)\s+(?:(?:only|just|merely|solely|exclusively)\b|(?:limited|confined|restricted)\s+to\b)"
    r"|\bnicht\s+(?:nur|bloß|bloss|allein|lediglich|ausschließlich)\b")
# Scope prepositions before a count; those that frame a denominator when
# they open the sentence; the words that restrict a sentence to fewer.
_SCOPE = frozenset({"of", "among", "amongst", "across", "over", "von", "unter", "aus", "über"})
_FRONT = frozenset({"of", "among", "amongst", "von", "unter", "aus"})
# Verbs whose object is a search's coverage ("searched all five hosts; only
# CORP-WS04 ..."), read like a scope preposition.
_SWEEP = frozenset({"searched", "scanned", "checked", "examined", "queried", "swept", "durchsucht",
                    "durchsuchte", "geprüft", "prüfte", "untersucht", "untersuchte"})
# Search verbs with a host-side sense (English lexical knowledge: a host
# queries a name, an implant checks in), read as a search only with "for".
_HOST_SIDE = frozenset({"queried", "checked"})
# What may stand between a search verb and a count it governs: the
# prepositions its object and its scope open ("searched for upd.ps1 on all
# five hosts", "was searched for on all five hosts"), determiners and
# identifier-shaped terms. by/from are absent: they make the hosts the
# act's agent or source ("queried by three hosts"), never its scope.
_ARG_PREP = frozenset({"for", "on", "in", "across", "over", "throughout", "within", "of", "at", "inside",
                       "through"})
_ARTICLE = frozenset({"a", "an", "this", "that"}) | _DET
_QUOTES = frozenset({'"', "'", "“", "”", "‘", "’", "`", "«", "»"})
_IDENT_RE = re.compile(r"[\d._/\\:-]")
# Auxiliaries between a head and its passive search participle.
_PASSIVE = frozenset({"is", "are", "was", "were", "be", "been", "being", "has", "have", "had", "wurde", "wurden",
                      "werden", "worden", "sind", "waren"})
_PERFECT = frozenset({"has", "have", "had"})
_RESTRICT = frozenset({"only", "alone", "solely", "exclusively", "just", "nur", "allein", "lediglich",
                       "ausschließlich"})
_COPULA = frozenset({"are", "were", "sind", "waren"})
# Sentence-first function words a count's digits may follow ("On 3 hosts").
_LEAD = frozenset({
    "on", "in", "at", "from", "to", "for", "with", "by", "about", "around", "approximately", "roughly",
    "nearly", "almost", "exactly", "some", "another", "only", "up", "more", "fewer", "less", "no", "an",
    "bei", "etwa", "rund", "genau", "fast", "knapp", "insgesamt", "weitere", "nur", "mindestens",
    "höchstens", "mehr", "weniger"}) | _DET | _TOTAL | _SCOPE | _CONJ | _DE_RESTRICT
_STOP = frozenset({";", ".", "!", "?"})
_TOKEN_RE = re.compile(r"[^\W_]+(?:[.:/\\'’_-][^\W_]+)*|[^\w\s]")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _tokens(text: str) -> list[tuple[str, int]]:
    return [(m.group(0), m.start()) for m in _TOKEN_RE.finditer(text or "")]


def _is_word(tok: str) -> bool:
    return bool(re.match(r"[^\W_]", tok))


def _number(tok: str) -> int | None:
    low = tok.lower()
    if low.isdigit() and len(low) <= 6:
        return int(low)
    return NUMBER_WORDS.get(low)


def _quantifier(low: str) -> bool:
    return low in _TOTAL or low in _EVERY or low in _BOTH or low in _SEVERAL or _number(low) is not None


def _ends_with(lows: list[str], j: int, seq: tuple[str, ...]) -> bool:
    k = j - len(seq) + 1
    return k >= 0 and tuple(lows[k:j + 1]) == seq


def _bare_after(toks: list[tuple[str, int]], lows: list[str], k: int, singular: bool, german: bool) -> bool:
    """Whether the head that ends before token ``k`` is bare."""
    if k >= len(toks) or not _is_word(toks[k][0]):
        return True
    low = lows[k]
    if low in _CONJ or low in _AUX:
        return True
    if low in _WHOLE_LEAD:
        j = k + 1
        while j < len(lows) and lows[j] in _WHOLE_FILL:
            j += 1
        if j < len(lows) and lows[j] in _WHOLE and (j + 1 >= len(toks) or not _is_word(toks[j + 1][0])
                                                    or lows[j + 1] in _CONJ or lows[j + 1] in _AUX):
            return True
    if german:
        word = toks[k][0]
        return word[:1].islower() and low not in _DE_RESTRICT and low not in _DET
    if re.fullmatch(r"[a-z]{3,}ed", low):
        return not (k + 1 < len(lows) and lows[k + 1] in _AGENT)
    return singular and bool(re.fullmatch(r"[a-z]{4,}s", low))


def _named_number(toks, idx: int) -> bool:
    """Whether the digits at token ``idx`` are part of a name: they follow a
    capitalised word that is not the sentence's first word or, when it is,
    no function word of _LEAD ("Windows 10 hosts", "Ubuntu 22 servers")."""
    p = idx - 1
    if p < 0 or not toks[idx][0].isdigit() or not _is_word(toks[p][0]) or not toks[p][0][:1].isupper():
        return False
    first = not any(_is_word(toks[x][0]) for x in range(p))
    return not (first and toks[p][0].lower() in _LEAD)


_DASHES = frozenset({"-", "–", "—"})


def _phrase_end(lows, he: int) -> int:
    """The last token of the count phrase whose head ends at token ``he``:
    an apposition right after the head (the counted hosts listed) belongs
    to the phrase, so the predicate is read after it: a bracketed group
    ("five hosts (CORP-DC01, ...) were"), a spaced-dash pair ("five hosts -
    CORP-DC01, ... - were"), or a comma-closed run of host-shaped names
    ("five hosts, CORP-DC01, ... and CORP-WS05, were"). An unclosed
    bracket or dash, or a run no comma closes, leaves the head's end."""
    k = he + 1
    if k >= len(lows):
        return he
    if lows[k] in ("(", "["):
        depth = 0
        for x in range(k, len(lows)):
            if lows[x] in ("(", "["):
                depth += 1
            elif lows[x] in (")", "]"):
                depth -= 1
                if depth == 0:
                    return x
        return he
    if lows[k] in _DASHES:
        for x in range(k + 1, len(lows)):
            if lows[x] in _STOP:
                break
            if lows[x] in _DASHES:
                return x
        return he
    if lows[k] == ",":
        x, names = k + 1, 0
        while x < len(lows) and (lows[x] == "," or lows[x] in _ENUM_JOIN or _machine_shaped(lows[x])):
            names += lows[x] != "," and lows[x] not in _ENUM_JOIN
            x += 1
        if names and lows[x - 1] == ",":
            return x - 1
    return he


def _swept(lows, he: int, pe: int) -> bool:
    """Whether the count whose head ends at token ``he`` (its phrase at
    ``pe``) is a search's coverage after its head: the subject of a passive
    search ("All five hosts were searched"), or, for a German head, the
    object of a verb-final one up to the clause's end ("alle fünf Rechner
    auf X durchsucht")."""
    k = pe + 1
    if lows[he] in _DE_HEADS:
        while k < len(lows) and lows[k] not in _STOP and lows[k] != ",":
            if lows[k] in _SWEEP:
                return True
            k += 1
        return False
    while k < len(lows) and lows[k] in _PASSIVE:
        k += 1
    # A passive participle follows a form of be (or werden) directly; after
    # has/have/had it is an active perfect, the hosts the actors ("All five
    # hosts have queried X"), and the count stays judged.
    return pe + 1 < k < len(lows) and lows[k - 1] not in _PERFECT and lows[k] in _SWEEP


def _search_scope(toks, lows, p: int) -> bool:
    """Whether the count phrase after token ``p`` is the scope of a search
    verb before it: walking back over _ARG_PREP, determiners, quotes and
    identifier-shaped terms only (the verb's object and particles), the
    first other word is a search verb that no article makes a modifier. A
    verb of _HOST_SIDE frees the count only when the walk crossed "for",
    the mark of a search's object ("upd.ps1 was checked for on all five
    hosts"); without it the hosts are where the act happened ("evil.example.com
    was queried on all five hosts", "checked in on all five hosts"), and
    the count stays judged."""
    crossed = False
    while p >= 0:
        tok, low = toks[p][0], lows[p]
        if low in _SWEEP:
            return not (p >= 1 and lows[p - 1] in _ARTICLE) and (crossed or low not in _HOST_SIDE)
        if not (low in _ARG_PREP or low in _DET or tok in _QUOTES
                or (_is_word(tok) and _IDENT_RE.search(tok))):
            return False
        crossed |= low == "for"
        p -= 1
    return False


def _framed(toks, lows, start: int, he: int, pe: int, restrict: set[int], restricted: bool) -> bool:
    """Whether the count phrase from token ``start`` to its head's end ``he``
    (its phrase's end ``pe``) is a total the sentence does not claim: a
    search's coverage (the object, passive subject or scope of a search
    verb: _swept, _search_scope), a count after a fronted of/among ("Of the
    five hosts, only ..."), or one after a scope preposition in a sentence
    holding a restriction word that is not the count's own ("only two
    hosts"); ``restricted``: the sentence holds one in another clause."""
    if _swept(lows, he, pe):
        return True
    p = start - 1
    while p >= 0 and (lows[p] in _DET or lows[p] in _TOTAL):
        p -= 1
    if p >= 0 and lows[p] not in _SWEEP and _search_scope(toks, lows, p):
        return True
    if p < 0 or not (lows[p] in _SCOPE or lows[p] in _SWEEP):
        return False
    if lows[p] in _SWEEP:
        return True
    if lows[p] in _FRONT:
        # fronted at its clause's start ("Of the five hosts, ...", "..., and of the five hosts ...")
        b = p - 1
        while b >= 0 and lows[b] not in (",", ";", ":") and lows[b] not in _CONJ:
            b -= 1
        if [lows[x] for x in range(b + 1, p) if _is_word(toks[x][0])] in ([], ["out"]):
            return True
    return restricted or any(x != start - 1 for x in restrict)


def counts(text: str, n_known: int, restricted: bool = False) -> list[tuple[int, bool, int, set[str], int]]:
    """The machine counts of one sentence (``text``, the analyst's words):
    ``(N, totality, head offset, the count phrase's words, the phrase's end
    offset)`` per judged count, N >= 2. ``totality``: all/every/each over the case's labels.
    ``restricted``: a restriction word stands in another clause of the
    sentence (after a ";")."""
    toks = _tokens(text)
    lows = [t.lower() for t, _ in toks]
    restrict = {x for x, low in enumerate(lows) if low in _RESTRICT}
    out = []
    i = 0
    while i < len(toks):
        low = lows[i]
        hs, he = i, i
        if low == "domain" and i + 1 < len(lows) and lows[i + 1] in ("controllers", "controller"):
            he = i + 1
            plural, singular, ambig = lows[i + 1] == "controllers", lows[i + 1] == "controller", False
        else:
            plural = low in _PLAIN_PL or low in _AMBIG_PL
            singular = low in _PLAIN_SG or low in _AMBIG_SG
            ambig = low in _AMBIG_PL or low in _AMBIG_SG
        i = he + 1
        if not (plural or singular):
            continue
        pe = _phrase_end(lows, he)
        hit = _count_at(toks, lows, hs, he, pe, plural, singular, ambig, n_known)
        if hit is not None and not _framed(toks, lows, hit[4], he, pe, restrict, restricted):
            out.append((*hit[:4], toks[pe][1] + len(toks[pe][0])))
    return out


def _count_at(toks, lows, hs, he, pe, plural, singular, ambig, n_known):
    j = hs - 1
    mod = ""
    if j >= 0 and _is_word(toks[j][0]) and not _quantifier(lows[j]) and lows[j] not in _DET \
            and lows[j] not in _OF:
        mod, j = lows[j], j - 1
    if mod in _OUTSIDE or (ambig and mod and mod not in _MACHINE_MOD):
        return None
    if pe + 1 < len(lows) and lows[pe + 1] in ("outside", "außerhalb"):
        return None
    det = j >= 0 and lows[j] in _DET
    if det:
        j -= 1
    if j < 0:
        return None
    q = lows[j]
    if q in _OF and j >= 1:
        # "three of the hosts" (a partitive), "all of the hosts", "each of the hosts"
        if _number(lows[j - 1]) is not None:
            n = _number(lows[j - 1])
            if not plural or n < 2 or any(_ends_with(lows, j - 2, seq) for seq in _UPPER):
                return None
            return (n + (1 if any(_ends_with(lows, j - 2, seq) for seq in _ABOVE) else 0), False,
                    toks[hs][1], {lows[x] for x in range(j - 1, he + 1)}, j - 1)
        j -= 1
        q = lows[j]
    words = {lows[x] for x in range(max(j, 0), he + 1)}
    german = lows[he] in _DE_HEADS or q in ("alle", "allen", "jede", "jeder", "jedes", "jedem", "jeden",
                                            "beide", "beiden", "sämtliche", "sämtlichen")
    n = _number(q)
    if n is not None:
        if not plural or _named_number(toks, j):
            return None
        start = j
        # "two of the five hosts", "3 out of 5 hosts", "drei von fünf
        # Rechnern": the partitive's first number, when it is no larger
        # (else "von" reads "from": "Ereignis 4624 von 5 Rechnern").
        k = j - 1
        if det and k >= 0 and lows[k] in _OF:
            k -= 1
        elif not det and k >= 1 and lows[k] in _DET and lows[k - 1] in _OF:
            k -= 2
        elif not det and k >= 1 and lows[k] in _OF:
            k -= 1
        else:
            k = None
        if k is not None and k >= 1 and lows[k] == "out" and lows[k + 1] == "of":
            k -= 1
        if k is not None and k >= 0:
            first = _number(lows[k])
            if first is not None and (first > n or _named_number(toks, k)):
                first = None
            if first is not None:
                n, start = first, k
                words.add(lows[k])
            elif lows[k] in _TOTAL or lows[k] in _EVERY:
                start = k
        elif j >= 1 and (lows[j - 1] in _TOTAL or lows[j - 1] in _DET and j >= 2 and lows[j - 2] in _TOTAL):
            start = j - 1
        for seq in _UPPER:
            if _ends_with(lows, start - 1, seq):
                return None
        if any(_ends_with(lows, start - 1, seq) for seq in _ABOVE):
            n += 1
        if n < 2:
            return None
        return (n, False, toks[hs][1], words, start)
    if q in _BOTH:
        return None if det or not plural else (2, False, toks[hs][1], words, j)
    if q in _SEVERAL:
        return None if not plural else (2, False, toks[hs][1], words, j)
    total = (q in _TOTAL and plural) or (q in _EVERY and (singular and not det or plural and lows[j + 1] in _OF))
    if not total or mod or n_known < 2:
        return None
    if not _bare_after(toks, lows, pe + 1, singular and not plural, german):
        return None
    return (n_known, True, toks[hs][1], words, j)


# A parenthetical: a bracketed group or a spaced-dash pair.
_PARENTHETICAL_RE = re.compile(r"\([^()]*\)|\[[^\[\]]*\]|\s[-–—]\s[^;]*?\s[-–—](?=\s|$)")
# Function words that give a parenthetical no predicate of its own (English
# and German lexical knowledge): prepositions, articles, and/or and the
# additive particles continue the clause around it and take its polarity
# ("not found on CORP-DC01 (or on the other four hosts)"). A polarity switch
# (but, except, only, unlike, aber, außer, nur) and every predicate
# ("present", "later", "infected") are not in it.
_ELLIPTIC = _ARG_PREP | _DET | _ENUM_JOIN | frozenset({
    "from", "to", "by", "as", "any", "also", "too", "likewise", "either",
    "auf", "an", "am", "im", "bei", "über", "von", "vom", "aus", "zu", "zum", "zur", "für", "durch", "als", "wie",
    "dem", "des", "das", "auch", "ebenfalls", "ebenso", "gleichfalls"})


def _elliptic(text: str, m: re.Match, at: int, words) -> bool:
    """Whether the parenthetical ``m`` around the count at ``at`` has no
    predicate of its own: outside its asides (parentheticals in it that do
    not hold the count) it holds only _ELLIPTIC words, quantifiers, machine
    names, the count's words ``words`` and the determiners and machine
    modifiers right before the count ("the other four hosts"). A machine
    modifier elsewhere is a predicate ("compromised on the other four
    hosts"), and so is one after the head ("the four hosts examined"):
    that parenthetical is read as its own clause."""
    off, end = m.start() + 1, m.end() - 1
    asides = [(n.start(), n.end()) for n in _PARENTHETICAL_RE.finditer(text, off, end)
              if not n.start() <= at < n.end()]
    toks = [(t.lower(), off + o) for t, o in _tokens(text[off:end])
            if not any(a <= off + o < b for a, b in asides)]
    k = lead = sum(o < at for _, o in toks)
    while lead and (toks[lead - 1][0] in _DET or toks[lead - 1][0] in _MACHINE_MOD or _quantifier(toks[lead - 1][0])):
        lead -= 1
    return all(not _is_word(t) or t in words or t in _ELLIPTIC or _quantifier(t) or _machine_shaped(t)
               or lead <= i < k for i, (t, _) in enumerate(toks))


def _absence_clause(text: str, at: int, stop: int | None = None, words=frozenset()) -> bool:
    """Whether the clause holding the count at offset ``at`` (its phrase up
    to ``stop``, its words ``words``) negates or states an absence, read
    outside the count phrase and the parentheticals (a bracketed group, a
    spaced-dash pair) of its scope: those split no clause and carry no
    negation of it ("the other four hosts - CORP-DC01, ... - lack it", "the
    four hosts searched (CORP-DC01, ...) show no task"; "ran on all five
    hosts (rows 3, 4: no errors)" stays judged). A count inside a
    parenthetical with a predicate of its own (`_elliptic` false) is read in
    the innermost such parenthetical, its own clause ("holds it (the other
    four hosts lack it)" is an absence; "is absent on CORP-DC01 (present on
    the other four hosts)" is judged). One with none continues the clause
    around it and takes its polarity: "missing on the other machines (four
    hosts)" and "not found on CORP-DC01 (or on the other four hosts)" are
    absences, "ran on CORP-WS04 (and on all five hosts)" is judged."""
    from .universal_from_truncated import _CLAUSE_SPLIT_RE
    stop = at if stop is None else stop
    lo, hi = 0, len(text)
    while True:
        m = next((m for m in _PARENTHETICAL_RE.finditer(text, lo, hi) if m.start() <= at < m.end()), None)
        if m is None or _elliptic(text, m, at, words):
            break
        lo, hi = m.start() + 1, m.end() - 1
    seg = text[lo:hi]
    a, s = at - lo, min(stop, hi) - lo
    masked = _PARENTHETICAL_RE.sub(lambda m: "_" * len(m.group(0)), seg)
    masked = masked[:a] + "_" * (s - a) + masked[s:]
    pos = 0
    for idx, piece in enumerate(_CLAUSE_SPLIT_RE.split(masked)):
        end = pos + len(piece)
        if idx % 2 == 0 and pos <= a < max(end, pos + 1):
            return bool(_NEGATION_RE.search(_FOCUS_RE.sub(lambda m: "_" * len(m.group(0)), piece)))
        pos = end
    return False


def _judged_counts(text: str, n_known: int, restricted: bool = False) -> list[tuple[int, bool, int, set[str]]]:
    return [c[:4] for c in counts(text, n_known, restricted)
            if c[0] <= n_known and not _absence_clause(text, c[2], c[4], c[3])]


def judged_count(sentence: str, n_known: int, restricted: bool = False) -> tuple[int, bool, set[str]] | None:
    """``(N, totality, count words)`` of the sentence's largest judged count,
    or None: a prescription, an absence clause, N < 2 and N above the case's
    labels are not judged. ``restricted``: see counts()."""
    from .universal_from_truncated import analysts_words, is_prescription
    text = analysts_words(sentence)
    if n_known < 2 or is_prescription(sentence):
        return None
    best = None
    for n, total, _at, words in _judged_counts(text, n_known, restricted):
        if best is None or n > best[0]:
            best = (n, total, words)
        elif n == best[0]:
            best = (n, best[1] or total, best[2] | words)
    return best


# --- sightings -----------------------------------------------------------

def _label_forms(known) -> dict[str, str]:
    from core.forensic_citation import host_name_forms
    out = {}
    for h in known:
        for f in (str(h).lower(), *host_name_forms(h)):
            out.setdefault(f, str(h).lower())
    return out


def sentence_terms(sentence: str, known, skip=()) -> tuple[set[str], set[str]]:
    """``(strong entities, names)`` of the sentence that bind a row: its
    strong entity values and identifier-shaped names, without case label
    forms and the count phrase's words."""
    from .citation_support import claim_terms
    terms = claim_terms(sentence, list(known))
    forms = _label_forms(known)
    strong = {e for e in terms["strong"] if e.split(":", 1)[1].lower() not in forms}
    names = {n for n in terms["names"] if n not in forms and n not in set(skip)}
    return strong, names


def _pattern_text(entry: dict) -> str:
    from core.evidence_identity import call_args
    from core.work_order import _PATTERN_KEYS, _held_where
    args = call_args(entry)
    text = " ".join(str(_held_where(v) if k == "where" else v) for k in _PATTERN_KEYS if (v := args.get(k)))
    return re.sub(r"\\(.)", r"\1", text).lower()


def _row_sights(view, i: int, row: str, labels: dict[str, str], own: str) -> set[str]:
    from core.forensic_citation import host_mentioned
    out = set()
    if view.hosts and i < len(view.hosts) and view.hosts[i] and view.hosts[i].lower() in labels:
        out.add(view.hosts[i].lower())
    for low, label in labels.items():
        if low != own and host_mentioned(label, row):
            out.add(low)
    return out


def row_sightings(entry: dict, strong, names, labels: dict[str, str], own: str, case_dir=None,
                  held: list | None = None) -> set[str]:
    """Routes (b) and (c) over one evidence call: the hosts its rows that
    hold a sentence term sight (lower-cased labels). ``held`` (a list) gets
    True appended when a row holds a term."""
    from .citation_support import _entity_in_row, _name_in, _read_paths, _view
    from .universal_from_truncated import _selective_search
    if not (strong or names):
        return set()
    try:
        view = _view(entry)
    except Exception:  # noqa: BLE001 - rows that cannot be read sight nothing
        return set()
    out: set[str] = set()
    try:
        pattern = _pattern_text(entry) if _selective_search(entry) else ""
    except Exception:  # noqa: BLE001 - arguments that do not read select nothing
        pattern = ""
    if pattern and any(_name_in(e.split(":", 1)[1].lower(), pattern) for e in strong) \
            or pattern and any(_name_in(n, pattern) for n in names):
        for i, row in enumerate(view.rows):
            out |= _row_sights(view, i, row, labels, own)
        if held is not None and view.rows:
            held.append(True)
        return out
    try:
        excluded = _read_paths(entry, case_dir)[0]
    except Exception:  # noqa: BLE001
        excluded = frozenset()
    read_names = {x.split(":", 1)[1] for x in excluded}
    strong_ok = [e for e in strong if e not in excluded]
    names_ok = [n for n in names if n not in read_names]
    for i, row in enumerate(view.rows):
        if any(_entity_in_row(e, row, view.eid.get(i)) for e in strong_ok) or any(_name_in(n, row) for n in names_ok):
            out |= _row_sights(view, i, row, labels, own)
            if held is not None and not held:
                held.append(True)
    return out


_DEMONSTRATIVE = frozenset({"these", "those", "diese", "diesen", "dieser", "jene", "jenen"})


def _machine_shaped(tok: str) -> bool:
    """A host-shaped name or an IPv4 address (``tok`` lower-cased)."""
    from core.forensic_citation import looks_like_host
    first = tok.split(".", 1)[0]
    return bool(_IPV4_RE.match(tok)) or bool(
        looks_like_host(tok) and (re.search(r"\d", first) and re.search(r"[a-z]", first)
                                  or re.search(r"[a-z]-[a-z]", first)))


def _enumerated(raw: str, labels: dict[str, str], restricted: bool = False,
                before: str = "") -> tuple[set[str], list[str]]:
    """The machines a sentence lists with a judged count: ``(case labels,
    lower-cased; other machines)``. Labels right after the count's head
    ("two hosts, CORP-WS04 and CORP-WS05") or right before "are/were the N
    <head>"; host-shaped names and IPv4 addresses that are no label form,
    right after the head. The list ends at a word that is neither, or at
    the clause's end. A demonstrative count ("those three workstations")
    points back to the nearest run of exactly N machines named together
    before it (joined by commas and and/or), in the sentence or in
    ``before`` (the description's earlier sentences): its labels are
    listed, its other names are other machines; with no such run it is a
    plain count."""
    from .universal_from_truncated import analysts_words
    forms = _label_forms(labels.values())
    text = analysts_words(raw)
    toks = _tokens(text)
    lows = [t.lower() for t, _ in toks]
    at = {off: x for x, (_tok, off) in enumerate(toks)}
    listed: set[str] = set()
    out: list[str] = []
    for _n, _total, off, _words in _judged_counts(text, len(labels), restricted):
        i = at[off] + (1 if lows[at[off]] == "domain" else 0)
        for k in range(i + 1, len(toks)):
            tok, word = lows[k], toks[k][0]
            if tok in _STOP:
                break
            if not _is_word(word) or tok in _ENUM_JOIN:
                continue
            if tok in forms:
                listed.add(forms[tok])
                continue
            if not _machine_shaped(tok):
                break
            if tok not in out:
                out.append(tok)
        b = at[off] - 1
        while b >= 0 and (_quantifier(lows[b]) or lows[b] in _DET or lows[b] in _MACHINE_MOD):
            b -= 1
        if any(lows[x] in _DEMONSTRATIVE for x in range(b + 1, at[off])):
            # its referent: the nearest run of exactly N machines named together before it
            runs, cur = [], []
            for tok in [t.lower() for t, _ in _tokens(analysts_words(before))] + lows[:b + 1]:
                if tok in forms or _machine_shaped(tok):
                    cur.append(tok)
                elif tok != "," and tok not in _ENUM_JOIN and cur:
                    runs.append(cur)
                    cur = []
            run = next((r for r in reversed([*runs, cur]) if len(set(r)) == _n), [])
            for tok in dict.fromkeys(run):
                if tok in forms:
                    listed.add(forms[tok])
                elif tok not in out:
                    out.append(tok)
        if b >= 0 and lows[b] in _COPULA:
            for x in range(b - 1, -1, -1):
                if lows[x] in _STOP:
                    break
                if not _is_word(toks[x][0]) or lows[x] in _ENUM_JOIN:
                    continue
                if lows[x] not in forms:
                    break
                listed.add(forms[lows[x]])
    return listed, out


def sightings(sentence: str, entries, known, *, own: str = "", case_dir=None, skip=(),
              start=frozenset(), restricted: bool = False, before: str = "") -> dict:
    """What the cited calls ``entries`` sight for ``sentence``: ``sighted``
    (lower-cased labels, from ``start`` on), ``spelled`` (enumerated
    machines that are no label and a cited row spells), ``named``
    (lower-cased labels the sentence lists with its count), ``unplaceable`` (a cited
    evidence call provenance places on no host), ``strong``/``names`` (the
    binding terms). ``before``: the description's text before the
    sentence, where a demonstrative count's machines are named."""
    from core.forensic_citation import citation_class

    from .citation_support import (
        _read_paths,
        call_read_hosts,
        has_output,
        is_trace_search,
    )
    labels = {str(h).lower(): str(h) for h in known if h}
    own = (own or "").lower()
    named, enum = _enumerated(sentence, labels, restricted, before)
    if own in named:
        own = ""
    strong, names = sentence_terms(sentence, known, skip)
    ev = [e for e in entries if isinstance(e, dict) and e.get("type") == "tool_call"
          and citation_class(e) == "evidence"]
    sighted = set(start)
    for hosts in call_read_hosts(ev, case_dir).values():
        if len(hosts) == 1 and hosts[0].lower() in labels:
            sighted.add(hosts[0].lower())
    unplaceable = False
    for e in ev:
        sighted |= row_sightings(e, strong, names, labels, own, case_dir)
        if not unplaceable and has_output(e) and not is_trace_search(e):
            try:
                unplaceable = not _read_paths(e, case_dir)[1]
            except Exception:  # noqa: BLE001
                unplaceable = True
    spelled = set()
    if enum:
        from tools.misc import _row_names_label
        assets = None
        for name in enum:
            if not _row_names_label(name, ev):
                continue
            label = ""
            if _IPV4_RE.match(name):
                try:
                    from core.own_assets import lookup, own_assets
                    assets = own_assets(case_dir) if assets is None and case_dir else assets
                    hit = lookup(assets, name, "ip") if assets else None
                    label = str((hit or {}).get("host") or "").lower()
                except Exception:  # noqa: BLE001 - an unread asset table binds no address
                    label = ""
            if label in labels:
                sighted.add(label)
            else:
                spelled.add(name)
    return {"sighted": sighted, "spelled": spelled, "named": named, "unplaceable": unplaceable,
            "strong": strong, "names": names}


# --- the gate --------------------------------------------------------------

# {case dir: [entries checked, a stamp seen]}: whether the read stamp can
# place any evidence call of the trace on a host. Checked over new calls
# only; once a stamp is seen it stays seen.
_INSTRUMENT: dict[str, list] = {}


def _instrument_sees(idx, case_dir) -> bool:
    from .citation_support import call_read_hosts
    slot = _INSTRUMENT.setdefault(str(case_dir or ""), [0, False])
    if slot[1]:
        return True
    entries = list((getattr(idx, "by_call_id", None) or {}).values())
    fresh = entries[slot[0]:]
    slot[0] = len(entries)
    slot[1] = bool(call_read_hosts(fresh, case_dir))
    return slot[1]


def _listed(names, limit: int = 6) -> str:
    names = list(names)
    head = ", ".join(names[:limit])
    return head + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _candidate_calls(sentence_terms_, missing, labels, own, cited, idx, case_dir) -> list[str]:
    """Per missing host up to two uncited evidence calls of the trace whose
    rows show a sentence term on that host, six in all: a row that sights
    it (routes (b) and (c)), or a row of a read of that one host (route (a)
    once cited). Never a read whose rows hold no term."""
    from core.forensic_citation import citation_class

    from .citation_support import call_read_hosts, has_output
    strong, names = sentence_terms_
    if not (strong or names) or not missing:
        return []
    per: dict[str, list[int]] = {h: [] for h in missing}
    for cid, e in (getattr(idx, "by_call_id", None) or {}).items():
        if cid in cited or not isinstance(e, dict) or e.get("type") != "tool_call" \
                or citation_class(e) != "evidence" or not has_output(e):
            continue
        held: list = []
        hit = row_sightings(e, strong, names, labels, own, case_dir, held)
        if held:
            stamp = call_read_hosts([e], case_dir).get(cid) or []
            if len(stamp) == 1:
                hit = hit | {stamp[0].lower()}
        for h in hit & set(per):
            if len(per[h]) < 2:
                per[h].append(cid)
        if sum(len(v) for v in per.values()) >= 6 or all(len(v) >= 2 for v in per.values()):
            break
    out = []
    for h, cids in per.items():
        if cids:
            out.append(f"{labels[h]}: call {' or '.join(str(c) for c in cids)}")
    return out[:6]


def _candidate_claims(sentence_terms_, missing, labels, case_dir, basis_ids) -> list[str]:
    """Per missing host up to two current claims whose sighted hosts hold it
    and whose statement holds a sentence term."""
    from core.claim_graph import CURRENT_BELIEF_STATUSES, load_graph, sighted_hosts

    from .citation_support import _entity_in_row, _name_in
    strong, names = sentence_terms_
    if not (strong or names) or not missing or not case_dir:
        return []
    try:
        nodes = (load_graph(case_dir) or {}).get("nodes") or {}
    except Exception:  # noqa: BLE001
        return []
    per: dict[str, list[str]] = {h: [] for h in missing}
    for nid, n in nodes.items():
        if not isinstance(n, dict) or n.get("kind") != "claim" or nid in basis_ids \
                or n.get("status") not in CURRENT_BELIEF_STATUSES:
            continue
        text = str(n.get("statement") or "").lower()
        if not (any(_entity_in_row(e, text) for e in strong) or any(_name_in(x, text) for x in names)):
            continue
        for h in sighted_hosts(n, labels.values()) & set(per):
            if len(per[h]) < 2:
                per[h].append(str(nid))
    return [f"{labels[h]}: {' or '.join(c)}" for h, c in per.items() if c][:6]


def _clauses(pieces: list[str]):
    """``(piece, restricted)`` per split_sentences piece: ``restricted`` when
    another piece of the same sentence (pieces a ";" joins) holds a
    restriction word in the analyst's words."""
    from .universal_from_truncated import analysts_words
    group: list[str] = []
    for x, piece in enumerate(pieces):
        group.append(piece)
        if piece.endswith(";") and x + 1 < len(pieces):
            continue
        has = [any(t.lower() in _RESTRICT for t, _ in _tokens(analysts_words(p))) for p in group]
        for y, p in enumerate(group):
            yield p, any(h for z, h in enumerate(has) if z != y)
        group = []


def check(ctx) -> dict | None:
    from core.forensic_citation import known_case_hosts

    from .universal_from_truncated import split_sentences
    door = getattr(ctx, "basis_nodes", None) is not None
    if not door:
        ctx.notes["counted_hosts"] = []
    desc = ctx.description or ""
    log = ctx.log
    case_dir = log.case_dir() if log is not None and hasattr(log, "case_dir") else None
    judged = []
    known: list[str] = []
    prior = ""
    for raw, restricted in _clauses(split_sentences(desc)):
        if not known:
            known = list(dict.fromkeys(known_case_hosts(case_dir))) if case_dir else []
            if len(known) < 2:
                return None
        hit = judged_count(raw, len(known), restricted)
        if hit is not None:
            judged.append((raw, hit, restricted, prior))
        prior += " " + raw
    if not judged or not _instrument_sees(ctx.idx, case_dir):
        return None
    labels = {h.lower(): h for h in known}
    by_id = getattr(ctx.idx, "by_call_id", None) or {}
    start: set[str] = set()
    if door:
        from core.claim_graph import sighted_hosts
        cids: list[int] = []
        for n in ctx.basis_nodes:
            start |= sighted_hosts(n, known)
            if n.get("kind") == "conclusion":
                # its evidence copies its bases' calls at promotion; the
                # bases (ctx.basis_nodes holds the current ones) are read instead
                continue
            cids += [int(c) for c in (n.get("input_call_ids") or []) if c]
            cids += [int(c) for c in (n.get("located_call_ids") or []) if c]
            cids += [int(c) for c in (n.get("analyst_call_ids") or []) if c]
            cids += [int(e["call_id"]) for e in n.get("evidence") or []
                     if isinstance(e, dict) and str(e.get("call_id") or "").isdigit()]
    else:
        cids = [int(c) for c in (ctx.input_call_ids or []) if c]
        if ctx.linked_call_id:
            cids.append(int(ctx.linked_call_id))
        cids += [int(c) for c in (ctx.located_call_ids or []) if c]
    cids = list(dict.fromkeys(cids))
    entries = [by_id[c] for c in cids if c in by_id]
    counted: set[str] = set()
    for raw, (n, total, words), restricted, prior in judged:
        seen = sightings(raw, entries, known, own=ctx.host, case_dir=case_dir, skip=words, start=start,
                         restricted=restricted, before=prior)
        shown = seen["sighted"]
        count = len(shown) + len(seen["spelled"])
        missing = sorted(seen["named"] - shown, key=lambda h: labels[h])
        if count >= n and not missing:
            counted |= shown
            continue
        if seen["unplaceable"]:
            continue
        rest = [h for h in labels if h not in shown and h not in missing]
        if total or n == len(known):
            missing, rest = missing + rest, []
        # A count short of hosts it does not list: candidates on any unsighted label.
        wanted = missing + (rest if n - count > len(missing) else [])
        terms = (seen["strong"], seen["names"])
        if door:
            basis_ids = {str(b.get("id") or "") for b in ctx.basis_nodes}
            cands = _candidate_claims(terms, wanted, labels, case_dir, basis_ids)
        else:
            own = (ctx.host or "").lower()
            cands = _candidate_calls(terms, wanted, labels, "" if own in wanted else own, set(cids),
                                     ctx.idx, case_dir)
        return _refusal(ctx, desc, raw, n, sorted(labels[h] for h in shown), sorted(seen["spelled"]),
                        missing=[labels[h] for h in missing], short=n - count, total=total, cands=cands,
                        door=door)
    if not door:
        ctx.notes["counted_hosts"] = sorted(labels[h] for h in counted)
    return None


def _refusal(ctx, desc, sentence, n, shown, spelled, *, missing, short, total, cands, door) -> dict:
    quoted = sentence if len(sentence) <= 100 else sentence[:97] + "..."
    k = len(shown) + len(spelled)
    seen = "the bases sight" if door else "the cited records sight"
    if k >= n:
        # the count is met; a host the sentence lists with it is not (two
        # names here keep the remedy inside error[:400]; the list follows)
        who = "no basis sights" if door else "no cited record sights"
        head = f"'{quoted}' names {_listed(missing, 2)}, which {who}. "
    elif k == 0:
        head = f"'{quoted}' counts {n} hosts, but {seen} none of the counted hosts. "
    else:
        head = f"'{quoted}' counts {n} hosts, but {seen} only {k} of them. "
    if door:
        remedy = ("Add to basis_ids claims whose reads sight the other hosts (record each with "
                  "misc.record_finding citing those reads first), or state only the hosts the bases sight.")
        cand = f" Claims that state the sentence's terms on a missing host: {'; '.join(cands)}." if cands else ""
    else:
        remedy = ("Cite in input_call_ids the calls that read each counted host's evidence or show it in a row, "
                  "or state only the hosts the cited records show instead of the count.")
        cand = f" Uncited calls that show the sentence's terms on a missing host: {'; '.join(cands)}." if cands else ""
    lists = []
    extra = max(0, short - len(missing)) if not total else 0
    if missing:
        lists.append(f"Not sighted: {_listed(missing)}.")
    if extra:
        lists.append(f"{extra} more counted host{'s' if extra > 1 else ''} not sighted.")
    if shown or spelled:
        lists.append(f"Sighted: {_listed([*shown, *spelled])}.")
    tail = (" " + " ".join(lists)) if lists else ""
    return {
        "success": False,
        "gate": GATE,
        "error": head + remedy + tail + cand,
        "step": remedy + tail + cand,
        "description": desc,
        "confidence": ctx.confidence,
        "objected_sentences": [sentence],
        "hosts_shown": [*shown, *spelled],
        "count": n,
    }

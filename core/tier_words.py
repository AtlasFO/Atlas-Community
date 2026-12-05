"""Tier words in model-written text, held against a stored tier.

A belief's confidence has two carriers: the tier field, which code sets and
moves (a conclusion's bound, a downgrade, a review), and the scale words a
model writes in a statement, a narrative, an answer or a reason. ``above``
names the scale words a text asserts that rank above a tier; ``beside`` the
tier names a text puts next to a belief id above that belief's stored tier.
Every reader of text that stands beside a tier uses these two, so one rule
decides what "ranks above" means.

One band below LIKELY: SUSPECTED and UNCONFIRMED both read "not
established", so only a likely-word or a confirmed-word is ever above a
tier.

The vocabulary is closed and lexical: the product's own tier names, the
German words a German-writing model uses for them (the report prints the
English names in every language), and the grammar words that mark a clause
as not asserting. No case knowledge.

A word is skipped, never guessed at, because a hit becomes a repair reason
or a printed line: a negated, conditional or modal clause ("not confirmed",
"if confirmed", "could be likely"); a comparison or a hedge ("likely rather
than confirmed", "more likely than", "partly confirmed", "to be confirmed");
the active verb with its object ("the log confirmed the logon", "bestätigt,
dass"); a quoted span; a word inside a path; a clause that names another
finding's F-id (the word is said about that finding, which prints its own
tier); the second of two process verbs ("compared and confirmed"); and a
word in a sentence that names the recorded tier in capitals ("Rated
SUSPECTED: the logon is confirmed, the upload is not shown"): that sentence
has graded itself, the word grades a part.

Ceiling of a closed vocabulary, not checked: the event sense of "confirmed"
("the push was confirmed by the user" is a hit), "assessed to be likely",
the month May and "once" (read as non-asserting, a miss), hyphen compounds,
synonyms (proven, established), and which point of a sentence a word
grades.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

# The band: SUSPECTED and UNCONFIRMED share the lowest rank.
RANK = {"UNCONFIRMED": 1, "SUSPECTED": 1, "LIKELY": 3, "CONFIRMED": 4}
# A belief id as the claim graph writes it (claim, conclusion, observation).
BELIEF_ID_RE = re.compile(r"\b[CNO]\d{4}\b")

_WORDS = {"likely": "LIKELY", "wahrscheinlich": "LIKELY", "confirmed": "CONFIRMED",
          "bestätigt": "CONFIRMED", "bestaetigt": "CONFIRMED"}
_WORD_RE = re.compile(r"(?<![\w/\\.-])(" + "|".join(_WORDS) + r")(e[rnms]?)?(?![\w/\\-]|\.\w)", re.I)
# Clause bounds: punctuation and contrastive conjunctions (a negation before
# "but" does not reach past it). "yet" is no bound ("not yet confirmed").
_CLAUSE_RE = re.compile(r"[.;:!?,()\[\]]|\b(?:but|however|although|though|whereas|while|aber|jedoch|doch|"
                        r"sondern|während|obwohl)\b", re.I)
# Anywhere earlier in the clause: a negator, a condition or a modal.
_NEG_RE = re.compile(r"(?i)(?:\b(?:not|never|no|none|nothing|cannot|nor|neither|without|lack\w*|absence|if|whether|"
                     r"unless|until|once|would|could|might|should|may|must|can|will|shall|nicht|nie|kein\w*|nichts|ohne|"
                     r"weder|ob|falls|wenn|sofern|muss|müssen|soll\w*|kann|können|könnte\w*|müsste\w*|wäre\w*)\b|n't)")
# Directly before the word: a degree word, an infinitive, the second half
# of a comparison, also as the second of two words joined by "or" ("rather
# than an established or likely conclusion").
_HEDGE_RE = re.compile(r"(?i)\b(?:more|less|least|partly|partially|eher|weniger|teilweise)\W+(?:\w+\W+)?$"
                       r"|\bto\s+be\s+$|\bzu\s+$"
                       r"|\b(?:rather\s+than|instead\s+of|statt|anstatt)\s+(?:an?\s+|ein\w*\s+)?"
                       r"(?:\w+\s+(?:or|oder)\s+)?$")
# Directly after the word: the first half of a comparison.
_INSTEAD_AFTER_RE = re.compile(r"(?i)^\s*(?:rather\s+than|instead\s+of|statt|anstatt)\b")
# "than" and German "als" compare only beside a comparative; "als" alone
# grades ("gilt als bestätigt").
_THAN_BEFORE_RE = re.compile(r"(?i)\b(?:than|als)\s+(?:an?\s+|ein\w*\s+)?$")
_THAN_AFTER_RE = re.compile(r"(?i)^\s*(?:than|als)\b")
_COMPARATIVE_RE = re.compile(r"(?i)\b(?:eher|mehr|weniger|lieber|vielmehr|rather|more|less)\b")
# A lowercase -er form before the than/als, one word between at most
# ("stärker belegt als"); grammar words in -er are no comparatives.
_ER_FORM_RE = re.compile(r"\b([a-zäöüß]{3,}er)\s+(?:\w+\s+)?(?i:than|als)\s+(?:(?i:an?|ein\w*)\s+)?$")
_ER_GRAMMAR = frozenset("daher bisher weiter sicher immer wieder leider vorher nachher seither unter hinter "
                        "außer ausser weder dieser jener jeder einer keiner welcher solcher mancher".split())
# The second of two process verbs: a step that was done, not a grade.
_PROCESS_PAIR_RE = re.compile(r"(?i)\b(?:\w+ed\s+and|ge\w+t\s+und)\s+$")
_SENTENCE_END_RE = re.compile(r"(?<=[.!?])\s")
# The names of the tiers at a rank, in capitals.
_OWN_TIER_RES = {rank: re.compile(r"\b(?:" + "|".join(t for t, r in RANK.items() if r == rank) + r")\b")
                 for rank in set(RANK.values())}
_FID_RE = re.compile(r"\bF-\d{3,}\b")
# The active verb with its object ("confirmed the logon", "bestätigt, dass"),
# unless a passive auxiliary stands before it ("is confirmed that").
_OBJECT_RE = re.compile(r"(?i)^\s*(?:(?:the|that|a|an|this|these|those|its|his|her|their|it|them|both|all|each|every|"
                        r"den|die|das|dass|dem|ein\w*)\b|,\s*da(?:ss|ß)\b)")
_PASSIVE_RE = re.compile(r"(?i)\b(?:is|are|was|were|been|be|being|ist|sind|war|waren|wurde|wurden|wird|werden)\s+"
                         r"(?:\w+\s+)?$")
# German perfect, active ("hat die Anmeldung bestätigt"); the reflexive
# asserts ("hat sich bestätigt").
_ACTIVE_PERFECT_RE = re.compile(r"(?i)\b(?:hat|haben|hatte|hatten)\b(?!.*\bsich\b)")
_QUOTED_RE = re.compile(r'"[^"]*"|“[^”]*”|„[^“”]*[“”]|«[^»]*»')
# Beside an id: the tier NAME in capitals, or alone as an element of a
# bracket ("C0001 (first run, confirmed)").
_NAME_RE = re.compile(r"\b(CONFIRMED|LIKELY)\b|[(,;]\s*(confirmed|likely)\s*(?=[),;])")
# A word that grades a noun an F-id bracket is tied to grades that finding (a
# cross-reference, as an F-id in the word's own clause is), but "(" bounds a
# clause, so the tie is read apart. Attributive: no copula before the word,
# then one or two words that are no conjunction, preposition or copula, then
# the bracket ("the confirmed logon (F-001) preceded"). Copula-subject: a
# bracket, a copula (one word between at most), the word, and before the
# bracket only a determiner and one or two words from the clause start ("The
# logon (F-001) is confirmed"). A bracket after a predicative word ("... is
# confirmed (F-001)") cites the text's source, and the word stays checked.
_TIE_STOP = frozenset("and or nor of to in on at by for with from as than is are was were be been being "
                      "und oder von zu im an auf mit für als ist sind war waren".split())
_ATTRIBUTIVE_RE = re.compile(r"^((?:\s+[\w'\u2019-]+){1,2})\s*\(([^()]*)\)")
_TIED_BEFORE_RE = re.compile(r"(?i)\(([^()]*)\)\s*(?:is|are|was|were|ist|sind|war|waren|wurde|wurden)\s+(?:\w+\s+)?$")
_TIED_SUBJECT_RE = re.compile(r"(?i)^\s*(?:(?:the|a|an|this|that|these|those|its|his|her|their|der|die|das|den|dem|"
                              r"des|ein\w*)\s+)?(?:[\w'\u2019-]+\s+){1,2}$")


def word_tier(word: str) -> str:
    """The tier a matched word names ("bestätigte" -> CONFIRMED)."""
    m = _WORD_RE.fullmatch(word or "")
    return _WORDS[m.group(1).lower()] if m else ""


def said(words: list[str]) -> str:
    """The words as a message names them: quoted, a lowercase one with the
    tier it stands for."""
    return ", ".join(f'"{w}"' if w.isupper() else f'"{w}" ({word_tier(w)})' for w in words)


def wording_note(what: str, words: list[str], tier: str, why: str, redo: str) -> str:
    """The record-time note for a text worded above its recorded tier, one
    form for every door: the words, the tier and what set it, and the one
    call that rewords the record. A note, never a refusal."""
    return (f"The {what} says {said(words)}, but it is recorded at {tier}{why}. The recorded tier is its grade, "
            f"and the report prints the {what} beside it. {redo}")


def _tied_fids(text: str, m: re.Match, clause: str) -> set[str]:
    """The F-ids of a bracket tied to the noun the word grades (above)."""
    ids: set[str] = set()
    a = _ATTRIBUTIVE_RE.match(text[m.end():])
    if a and not _PASSIVE_RE.search(clause) and not set(a.group(1).lower().split()) & _TIE_STOP:
        ids |= set(_FID_RE.findall(a.group(2)))
    before = text[:m.start()]
    b = _TIED_BEFORE_RE.search(before)
    if b and _TIED_SUBJECT_RE.match(_CLAUSE_RE.split(before[:b.start()])[-1]):
        ids |= set(_FID_RE.findall(b.group(1)))
    return ids

def _asserted(text: str, m: re.Match, own_fid: str | None) -> bool:
    clause = _CLAUSE_RE.split(text[:m.start()])[-1]
    after = text[m.end():]
    if _NEG_RE.search(clause) or _HEDGE_RE.search(clause) or _INSTEAD_AFTER_RE.match(after):
        return False
    comparative = bool(_COMPARATIVE_RE.search(clause))
    if _THAN_BEFORE_RE.search(clause):
        er = _ER_FORM_RE.search(clause)
        if comparative or (er and er.group(1) not in _ER_GRAMMAR):
            return False
    if _THAN_AFTER_RE.match(after) and (comparative or (m.group(2) or "").lower() == "er"):
        return False
    if set(_FID_RE.findall(clause + " " + _CLAUSE_RE.split(after)[0])) - {own_fid}:
        return False
    if _tied_fids(text, m, clause) - {own_fid}:
        return False
    if _WORDS[m.group(1).lower()] == "CONFIRMED" and not m.group(0).isupper():
        if _PROCESS_PAIR_RE.search(clause):
            return False
        if _OBJECT_RE.match(after) and not _PASSIVE_RE.search(clause):
            return False
        if m.group(1).lower() != "confirmed" and _ACTIVE_PERFECT_RE.search(clause):
            return False
    return True


def above(text: str, tier: str, own_fid: str | None = None) -> list[str]:
    """The scale words ``text`` asserts that rank above ``tier``, as
    written, each once; none for an unknown tier. ``own_fid`` is the F-id
    of the finding the text is about: a clause naming it is checked."""
    rank = RANK.get(str(tier or "").upper(), 0)
    if not rank:
        return []
    text = _QUOTED_RE.sub(lambda q: " " * len(q.group(0)), text or "")
    out = []
    for m in _WORD_RE.finditer(text):
        if RANK[_WORDS[m.group(1).lower()]] <= rank or not _asserted(text, m, own_fid):
            continue
        sentence = _SENTENCE_END_RE.split(text[:m.start()])[-1] + _SENTENCE_END_RE.split(text[m.start():])[0]
        if not _OWN_TIER_RES[rank].search(sentence):
            out.append(m.group(0))
    return list(dict.fromkeys(out))


def beside(text: str, tiers: Mapping[str, str]) -> list[tuple[str, str, str]]:
    """(belief id, tier named beside it, stored tier) for each tier name
    that stands in the sentence stretch after a belief id, up to the next
    id, and ranks above the tier ``tiers`` holds for that id. A negated
    name ("C0001 is LIKELY, not CONFIRMED") and an unknown id are skipped."""
    text = text or ""
    out: list[tuple[str, str, str]] = []
    ids = list(BELIEF_ID_RE.finditer(text))
    for k, m in enumerate(ids):
        stored = str(tiers.get(m.group(0)) or "").upper()
        if stored not in RANK:
            continue
        end = ids[k + 1].start() if k + 1 < len(ids) else len(text)
        stretch = re.split(r"(?<=[.!?])\s", text[m.end():end])[0]
        for w in _NAME_RE.finditer(stretch):
            name = (w.group(1) or w.group(2)).upper()
            pos = w.start(1) if w.group(1) else w.start(2)
            if RANK[name] > RANK[stored] and not _NEG_RE.search(_CLAUSE_RE.split(stretch[:pos])[-1]):
                out.append((m.group(0), name, stored))
    return list(dict.fromkeys(out))

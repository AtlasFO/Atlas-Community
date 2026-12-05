"""Deterministic citation check.

`reason.cite_check`'s own job description is a string match — "UNCITED: the
value appears in the finding but not in supporting_evidence". This implements
exactly that, deterministically, so a finding recorded WITH inline
supporting_evidence does not need a separate 8B-model round-trip.

Scope: only unambiguous artifact *values* are required to be cited — IPv4
addresses, hashes (32-64 hex), MITRE technique IDs, absolute file paths, and
registry keys. Prose, numbers, and ambiguous tokens are intentionally NOT
required (matching cite_check, which only flags concrete artifact claims).
"""
import re

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HASH = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
_TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# Absolute unix path with >= 2 segments (avoids matching a lone "/tmp").
_UNIX_PATH = re.compile(r"/[A-Za-z0-9._\-]+(?:/[A-Za-z0-9._\-]+)+")
# A slash-joined run of bare words ("time/src/dst/action", "fields:time/src")
# matches _UNIX_PATH from its second word on. Such a match is no path claim:
# a bare word run led by the text's start, a space or ( " ' ` , ; : stands
# right before it, and its last segment has no file-name extension. Limit: an
# extensionless file named without a leading slash ("root/.ssh/authorized_keys")
# is dropped too; the absolute form stays a claim.
_BARE_LEAD = re.compile(r"(?:^|[\s(\"'`,;:])[A-Za-z0-9_\-]+$")
_FILE_EXT = re.compile(r"\.[A-Za-z0-9]{1,8}$")
# Windows path or registry key.
# Do NOT allow whitespace inside the path match — otherwise
# ``D:\foo\bar.txt and D`` is extracted as one claim (a citation storm in
# one report). Paths with spaces remain citable when quoted in supporting_evidence
# via the full description substring check the agent supplies.
_WIN_PATH = re.compile(r"[A-Za-z]:\\[\\A-Za-z0-9._\-]+")
_REG_KEY = re.compile(r"\bHK(?:LM|CU|U|CR|CC)\\[\\A-Za-z0-9._\-]+", re.IGNORECASE)


def _trim_sentence_dots(value: str) -> str:
    """A path or key that ends a sentence takes the sentence's full stop, or
    an ellipsis, into the match, since "." is a segment character. A trailing
    dot is never part of a Windows file name and practically never of a Unix
    one; the cost is that a Unix path that really ends in ".." reads as its
    parent here."""
    return value.rstrip(".")


def extract_claims(finding: str) -> list[tuple[str, str]]:
    """Return [(kind, value), ...] of citable artifact values in the finding."""
    text = finding or ""
    claims: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(kind: str, value: str):
        key = value.lower()
        if key and key not in seen:
            seen.add(key)
            claims.append((kind, value))

    for m in _IPV4.findall(text):
        add("ipv4", m)
    for m in _HASH.findall(text):
        add("hash", m)
    for m in _TID.findall(text):
        add("technique_id", m)
    for m in _REG_KEY.findall(text):
        add("registry_key", _trim_sentence_dots(m))
    for m in _WIN_PATH.findall(text):
        add("path", _trim_sentence_dots(m.strip()))
    for m in _UNIX_PATH.finditer(text):
        if _BARE_LEAD.search(text[:m.start()]) and not _FILE_EXT.search(m.group(0).rstrip(".")):
            continue
        add("path", _trim_sentence_dots(m.group(0)))
    return claims


def value_forms(value: str) -> list[str]:
    """The forms a value takes in evidence text (core.json_text.forms:
    as written, JSON-escaped, and for a value the model copied escaped
    unescaped without making a control character), lowered. The evidence
    is never decoded. The escape handling still outside core.json_text,
    each with its own grammar or canon: core.entities._names_norm (a token
    canon on both sides), core.entities' value regex (a backslash as either
    separator), the pivot ledger's search-text reading in core.ioc_pivots,
    core.intel_readers' STIX pattern (\\'), and citation_support's halving
    of the finding text."""
    from core.json_text import forms
    return list(dict.fromkeys(f.lower() for f in forms(value)))


_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")
# What may stand before a path in a row: text start, whitespace, a quote,
# "=", ":", a bracket, a list or table separator, a ">" prompt.
_PATH_START = frozenset(" \t\r\n\"'`=:([,|>")


def _path_forms(value: str) -> tuple[list[str], list[str]]:
    """For a drive path: the forms with the other separator, which the
    drive anchors (held anywhere), and the drive-less forms (held only at a
    path start, _anchored), each with its escape forms (value_forms). A
    path of one component after the drive has no drive-less form: a bare
    file name is no path."""
    if not _DRIVE_PATH.match(value or ""):
        return [], []
    rest = [c for c in re.split(r"[\\/]+", value[3:]) if c]
    anywhere = [f for sep in ("\\", "/") for f in value_forms(value[:2] + sep + sep.join(rest))]
    anchored = [] if len(rest) < 2 else [f for sep in ("\\", "/") for f in value_forms(sep.join(rest))]
    return list(dict.fromkeys(anywhere)), list(dict.fromkeys(anchored))


def _at_start(text: str, i: int) -> bool:
    if i <= 0:
        return True
    c = text[i - 1]
    if c == ":":
        # A drive letter and its colon are never a start: "d:\temp\x.exe"
        # holds no drive-less "temp\x.exe" of another volume.
        return not (i >= 2 and text[i - 2].isalpha() and (i == 2 or not (text[i - 3].isalnum() or text[i - 3] == "_")))
    return c in _PATH_START


def _anchored(text: str, i: int) -> bool:
    """A drive-less form at ``i`` starts a path: at a start, or after one
    separator (escaped or not) that itself stands at a start."""
    if _at_start(text, i):
        return True
    return any(text[max(0, i - len(sep)):i] == sep and _at_start(text, i - len(sep)) for sep in ("\\\\", "\\", "/"))


def held_span(value: str, text_lower: str) -> tuple[int, int] | None:
    """Where the value occurs in an already lowered text, in a form it takes
    there (value_forms; a drive path also with the other separator, or
    without its drive at a path start), or None. Ceiling: a drive-less form
    holds another volume's path with the same tail; a mount-prefixed path
    (<mount>/fs/Windows/...) is not followed."""
    text = text_lower or ""
    for f in value_forms(value):
        pos = text.find(f) if f else -1
        if pos >= 0:
            return pos, pos + len(f)
    anywhere, anchored = _path_forms(value)
    for f in anywhere:
        pos = text.find(f.lower()) if f else -1
        if pos >= 0:
            return pos, pos + len(f)
    for f in anchored:
        f = f.lower()
        pos = text.find(f) if f else -1
        while pos >= 0:
            if _anchored(text, pos):
                return pos, pos + len(f)
            pos = text.find(f, pos + 1)
    return None


def held_form(value: str, text_lower: str) -> str:
    """The form in which the value occurs in an already lowered text
    (held_span), "" when none does."""
    span = held_span(value, text_lower)
    return text_lower[span[0]:span[1]] if span else ""


def held_spans(value: str, text_lower: str) -> list[int]:
    """Where every occurrence of the value starts in an already lowered
    text, in any form held_span reads; a form found inside another form's
    occurrence is that occurrence."""
    text = text_lower or ""
    anywhere, anchored = _path_forms(value)
    out = set()
    for f in [*value_forms(value), *(a.lower() for a in anywhere)]:
        if f:
            out |= {m.start() for m in re.finditer(re.escape(f), text)}
    for f in anchored:
        out |= {m.start() for m in re.finditer(re.escape(f.lower()), text) if _anchored(text, m.start())}
    return sorted(p for p in out if not any(q < p < q + len(value) for q in out))


def deterministic_cite_check(finding: str, supporting_evidence: str) -> dict:
    """Verify every citable artifact value in `finding` appears in
    `supporting_evidence`. Mirrors reason.cite_check's verdict vocabulary."""
    evidence = (supporting_evidence or "").lower()
    # A technique id is the analyst's classification of what the artifacts
    # show; no tool output ever contains "T1136.001", so requiring it there
    # would downgrade every finding that names its technique.
    # mitre_techniques= is where techniques are validated.
    claims = [(k, v) for k, v in extract_claims(finding) if k != "technique_id"]

    if not claims:
        # No concrete artifact claims to verify (prose-only finding).
        return {"verdict": "ALL_CITED", "cited_claims": [], "uncited_claims": []}

    if not evidence.strip():
        return {
            "verdict": "INSUFFICIENT_EVIDENCE",
            "cited_claims": [],
            "uncited_claims": [v for _, v in claims],
        }

    cited, uncited = [], []
    for _kind, value in claims:
        if held_form(value, evidence):           # evidence is lowered above
            cited.append(value)
        else:
            uncited.append(value)

    verdict = "UNCITED_CLAIMS_PRESENT" if uncited else "ALL_CITED"
    return {"verdict": verdict, "cited_claims": cited, "uncited_claims": uncited}

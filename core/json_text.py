"""JSON escapes in tool text, read in one place.

A tool's output is stored and shown as JSON text: a backslash doubled, a
quote escaped, a control character or a non-ASCII letter as an escape. A
model copies a value of it through its own JSON arguments, so the copy
arrives with no escaping, with the text's, or with more. Each comparison of
model text with tool text is one of three situations:

- text known to be JSON, possibly cut mid-string: ``unescape``;
- a value against stored text whose escaping is unknown: the value's
  ``forms``, looked for in the text as stored;
- a copy at an unknown depth against shown text: both sides read through
  ``unslashed``, or ``halved`` for text one JSON level deep (the shown
  view) and a copy of it; text known to be decoded is also compared as
  written.
"""
from __future__ import annotations

import json
import re

# One escape: a surrogate pair, a four-hex \u escape, or any one character.
_ESC_RE = re.compile(r"\\(u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[\s\S])")
_PLAIN = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_SAFE = frozenset('"\\/')


def _walk(raw: str, safe: bool) -> str:
    def one(m: re.Match) -> str:
        s = m.group(1)
        if len(s) == 1:
            return _PLAIN[s] if s in _PLAIN and (not safe or s in _SAFE) else m.group(0)
        if len(s) == 11:
            return chr(0x10000 + ((int(s[1:5], 16) - 0xD800) << 10) + int(s[7:], 16) - 0xDC00)
        c = int(s[1:], 16)
        return m.group(0) if 0xD800 <= c < 0xE000 or (safe and c < 0x20) else chr(c)
    return _ESC_RE.sub(one, str(raw or ""))


def unescape(raw: str) -> str:
    """Text known to be JSON string content, its escapes decoded, whole or
    cut anywhere: the eight JSON escapes and ``\\uXXXX`` (a surrogate pair
    as its one character), left to right, so a doubled separator is one
    backslash and never the start of ``\\n``. An unknown escape, a ``\\u``
    without four hex digits, a trailing backslash and a lone surrogate
    escape stay as written; json.loads emits the lone surrogate instead.
    Limit: a text cut between a pair's two halves keeps the first half as
    written."""
    return _walk(raw, False)


def safe_unescape(raw: str) -> str:
    """``unescape`` that never makes a control character: only ``\\\\``,
    ``\\"``, ``\\/`` and a ``\\uXXXX`` of a printable character are decoded;
    ``\\n``, ``\\t`` and the other control escapes stay as written. For a
    value that may be escaped or may be a raw Windows path (``C:\\temp``)."""
    return _walk(raw, True)


def _escaped(text: str, ascii_: bool) -> str:
    return json.dumps(text, ensure_ascii=ascii_)[1:-1]


# A UNC head: two backslashes, then a name.
_UNC_HEAD_RE = re.compile(r"\\\\(?=[^\\])")
_SINGLE_RE = re.compile(r"(?<!\\)\\(?!\\)")


def _down(text: str, read) -> str:
    """``text`` read one escaping level down by ``read``; a UNC head in a
    text that also holds a single backslash is the path's own (a raw UNC
    path), never escaping, and stays."""
    head = "\\\\" if _UNC_HEAD_RE.match(text) and _SINGLE_RE.search(text) else ""
    return head + read(text[len(head):])


def forms(value: str) -> list[str]:
    """The forms a value takes in stored text, as written first: escaped as
    json.dumps writes it (with and without ensure_ascii); for a value with
    a backslash, a copy of escaped text, also what it reads as one and two
    levels down (safe_unescape) and with only its doubled backslashes
    halved (a backslash before a quote kept literal), each as written and
    escaped; a value wrapped in double quotes also as the JSON string of
    each form of what they wrap (the quotes the stored text's own). Each
    once, in this order; the caller folds them and looks for any of them in
    the text as stored. Limit: a copy three or more levels deeper than the
    stored text."""
    value = str(value or "")
    readings = [value]
    if "\\" in value:
        once = _down(value, safe_unescape)
        readings += [once, _down(once, safe_unescape), _down(value, lambda t: t.replace("\\\\", "\\"))]
    out = [f for r in readings for f in (r, _escaped(r, False), _escaped(r, True))]
    if len(value) > 2 and value[0] == value[-1] == '"':
        out += ['"' + f + '"' for f in forms(value[1:-1])]
    return list(dict.fromkeys(out))


def unslashed(text: str) -> str:
    """A text with each run of backslashes read as one and the backslash
    before a quote dropped: every escaping depth gives one text, so it is
    applied to both sides. Limit: a real double backslash (a UNC head) and
    a value's trailing backslash before a closing quote read as escaping."""
    return re.sub(r'\\(?=")', "", re.sub(r"\\{2,}", lambda m: "\\", str(text or "")))


def halved(text: str) -> str:
    """A text one JSON escaping level down, without decoding letters: an odd
    run of backslashes before a quote loses the one that escapes the quote,
    then each pair reads as one. The run's parity tells an escaped quote
    from a value ending in a backslash before its closing quote. For text
    one JSON level deep (the shown view) and a copy of it, on both sides; a
    decoded value cut from its closing quote keeps a trailing backslash the
    copy loses here, so decoded text is also compared as written. Limits: a
    copy that doubled some backslashes of a run and not others reads as
    another text; so does a decoded copy holding a backslash before a quote
    (an escaped quote in a command line) against the JSON view."""
    text = re.sub(r'\\+(?=")', lambda m: m.group()[1:] if len(m.group()) % 2 else m.group(), str(text or ""))
    return text.replace("\\\\", "\\")


def undoubled(text: str) -> str:
    """A text whose backslashes all come in pairs, each pair read as one:
    then every pair is escaping. A text with a single backslash anywhere is
    returned as it is, so a real UNC head (``\\\\srv\\c$``) keeps its host."""
    text = str(text or "")
    if "\\\\" in text and not re.search(r"(?<!\\)\\(?!\\)", text):
        text = text.replace("\\\\", "\\")
    return text

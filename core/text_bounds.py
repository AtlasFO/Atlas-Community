"""One cut rule for texts a model reads in a bounded room."""
from __future__ import annotations

import re
from typing import Any


def cut(text: Any, limit: int) -> str:
    """The text within ``limit``: whole when it fits, else up to its last
    sentence end inside the bound when that keeps half of it, else up to
    its last word boundary, with a clip mark; never a cut inside a word."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    ends = [m.end() for m in re.finditer(r"[.;](?=\s)", t[:limit])]
    if ends and ends[-1] >= limit // 2:
        return t[:ends[-1]]
    head = t[:max(1, limit - 1)]
    space = head.rfind(" ")
    if space >= limit // 2:
        head = head[:space]
    return head.rstrip(" ,;:-") + "\u2026"


def cut_keep_end(text: Any, limit: int) -> str:
    """The text within ``limit``: whole when it fits, else its leading whole
    sentences and its last sentence around " ... ". For a remedy text, which
    names its cheaper way out at its end as often as after its first
    instruction: neither a head cut nor a head-and-tail cut by characters
    keeps both. By ``cut`` when the last sentence takes more than half the
    room or no leading sentence fits beside it."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    ends = [m.end() for m in re.finditer(r"[.;](?=\s)", t)]
    if ends:
        last = t[ends[-1]:].strip()
        fit = [e for e in ends if e <= limit - len(last) - 5]
        if last and len(last) <= limit // 2 and fit:
            return t[:fit[-1]] + " ... " + last
    return cut(t, limit)

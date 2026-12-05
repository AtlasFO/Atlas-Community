"""Text reaches WCAG AA (4.5:1) in both themes. Each theme's text tokens clear
it on the bare surfaces (bg-0 to bg-3, the light theme also on its hover
surface bg-hl). Every text colour that lands on a fill a rule paints (a
translucent tint, a token fill such as --bad-soft, the hover fill bg-hl, a
solid fill) clears it on that fill, a translucent one composited over each
bare surface of the theme. Text on a solid status or accent fill (--on-fill)
clears it on those fills. Pairs are read from atlas.css alone and from
atlas.css plus one page's <style> blocks at a time, as a browser loads them,
so a new pill, badge or button is checked as it is added (DESIGN.md says what
is checked)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

DASH = Path(__file__).resolve().parents[2] / "dashboard"
AA = 4.5


def _strip(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


CSS = _strip((DASH / "assets" / "atlas.css").read_text(encoding="utf-8"))
_VALUE = r"#[0-9a-fA-F]{6}\b|rgba\([^)]*\)"


def _rgba(value: str) -> tuple:
    if value.startswith("#"):
        return tuple(int(value[i:i + 2], 16) for i in (1, 3, 5)) + (1.0,)
    r, g, b, a = (x.strip() for x in value[5:-1].split(","))
    return int(r), int(g), int(b), float(a)


def _block(selector: str) -> dict[str, tuple]:
    body = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", CSS).group(1)
    return {k: _rgba(v) for k, v in re.findall(r"(--[\w-]+)\s*:\s*(" + _VALUE + ")", body)}


DARK = _block(":root")
LIGHT = {**DARK, **_block(':root[data-theme="light"]')}
THEMES = {"dark": (DARK, ["--bg-0", "--bg-1", "--bg-2", "--bg-3"]),
          "light": (LIGHT, ["--bg-0", "--bg-1", "--bg-2", "--bg-3", "--bg-hl"])}


def _lum(c):
    lin = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _ratio(text, ground):
    hi, lo = sorted((_lum([x / 255 for x in text[:3]]), _lum(ground)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _over(fill, surface):
    a = fill[3]
    return [(a * f + (1 - a) * s) / 255 for f, s in zip(fill[:3], surface[:3])]


# ── The cascade as one page loads it ─────────────────────────────────────────
# A deliberate model, not a CSS engine: rules inside @media count as if their
# query held, a later rule overrides an earlier one for the same selector, and
# class combinations set only in markup (an element carrying .chip and .live)
# are not visible.

_SIMPLE = re.compile(r"::?[\w-]+(?:\((?:[^()]|\([^()]*\))*\))?|[.#][\w-]+|\[[^\]]*\]|[\w*-]+")


def _cascade(css: str):
    colour, fill = {}, {}
    for sels, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        c = re.search(r"(?<![-\w])color:\s*var\((--[\w-]+)\)", body)
        b = re.search(r"background(?:-color)?:\s*([^;}]+)", body)
        for sel in re.split(r",(?![^()]*\))", sels):
            sel = " ".join(sel.split())
            if c:
                colour[sel] = c.group(1)
            if b:
                fill[sel] = b.group(1).replace("!important", "").strip()
    return colour, fill


def _last(sel: str):
    """A selector split into its ancestors and its last compound."""
    depth, cut = 0, 0
    for i, ch in enumerate(sel):
        depth += (ch in "([") - (ch in ")]")
        if depth == 0 and ch in " >+~":
            cut = i + 1
    return sel[:cut], sel[cut:]


def _bases(sel: str) -> list[str]:
    """The selector, then its compound bases: .pill.narration, .pill. A
    pseudo-element is a box of its own (a bar, a dot) and has no base, so
    text a pseudo-element inherits is not paired."""
    head, comp = _last(sel)
    parts = _SIMPLE.findall(comp)
    if any(p.startswith("::") for p in parts):
        return [sel]
    return [head + "".join(parts[:n]) for n in range(len(parts), 0, -1)]


def _parts(sel: str) -> set[str]:
    return set(_SIMPLE.findall(_last(sel)[1]))


def _pairs(css: str) -> list[tuple[str, str, str, str]]:
    """(fill rule, text rule, text token, fill value) for every text colour
    that lands on a fill a rule paints: the rule's own colour or its compound
    base's (.pill.narration takes .pill's), each descendant rule's colour (a
    hover descendant before the plain one), and each variant of the control
    that sets a colour and keeps the fill (no fill of its own, none on hover)."""
    colour, fill = _cascade(css)
    found = []
    for sel, value in fill.items():
        own = next((b for b in _bases(sel) if b in colour), None)
        if own:
            found.append((sel, own, colour[own], value))
        base = re.sub(r":hover\b", "", sel)
        for d in colour:
            prefix = next((p for p in (sel, base) if d.startswith(p + " ")), None)
            if prefix is None or d in fill:
                continue
            tail = d[len(prefix) + 1:]
            hit = next(x for x in (f"{sel} {tail}", f"{base} {tail}") if x in colour)
            found.append((sel, hit, colour[hit], value))
        head = _last(base)[0]
        for v in colour:
            if v in fill or not _parts(v) > _parts(base) or not _last(v)[0].endswith(head):
                continue
            links = [b for b in _bases(v) if _parts(b) > _parts(base)]
            if not any(b in fill or b + ":hover" in fill for b in links):
                found.append((sel, v, colour[v], value))
    return sorted(set(found))


def _page_css(page: Path) -> str:
    styles = re.findall(r"<style[^>]*>(.*?)</style>", page.read_text(encoding="utf-8"), re.S)
    return CSS + _strip("\n".join(styles))


# brain_globe.html draws its own palette: DESIGN.md "Out of system", the rule
# test_css_tokens_defined.py applies.
PAGES = sorted(p.name for p in DASH.glob("*.html") if p.name != "brain_globe.html")
SHEETS = {"atlas.css": CSS, **{name: _page_css(DASH / name) for name in PAGES}}


def _fill_rgba(value: str, pal: dict, where: str):
    """The fill as rgba; None for a fill that is not one colour (transparent,
    a gradient, an image). A token the palette lacks fails."""
    m = re.fullmatch(r"var\((--[\w-]+)\)", value)
    if m:
        assert m.group(1) in pal, f"{where}: fill {value} is not a palette colour"
        return pal[m.group(1)]
    return _rgba(value) if re.fullmatch(_VALUE, value) else None


TEXT_TOKENS = ["--fg-0", "--fg-1", "--fg-2", "--ok", "--warn", "--bad", "--partial", "--accent",
               "--neutral", "--conf-confirmed", "--conf-likely", "--conf-suspected", "--conf-unconfirmed"]


@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("token", TEXT_TOKENS)
def test_text_colours_clear_aa_on_every_bare_surface(theme, token):
    pal, surfaces = THEMES[theme]
    for surface in surfaces:
        r = _ratio(pal[token], [x / 255 for x in pal[surface][:3]])
        assert r >= AA, f"{theme}: {token} on {surface}: {r:.2f}"


@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("sheet", SHEETS)
def test_text_clears_aa_on_every_fill_it_lands_on(theme, sheet):
    pal, surfaces = THEMES[theme]
    for fill_sel, text_sel, token, value in _pairs(SHEETS[sheet]):
        where = f"{theme} {sheet}: {text_sel} on {fill_sel}"
        assert token in pal, f"{where}: text {token} is not a palette colour"
        rgba = _fill_rgba(value, pal, where)
        if rgba is None:
            continue
        for surface in surfaces:
            r = _ratio(pal[token], _over(rgba, pal[surface]))
            assert r >= AA, f"{where} ({value} over {surface}): {r:.2f}"


def test_the_pair_finder_reads_the_pairs_it_claims():
    shared = _pairs(CSS)
    assert {t for _, _, t, _ in shared} >= {"--ok", "--warn", "--bad", "--accent", "--conf-likely"}
    # The bg-hl hover fill: the chip's own text and its count, the hover count first.
    assert (".chip:hover", ".chip:hover", "--fg-0", "var(--bg-hl)") in shared
    assert (".chip:hover", ".chip:hover .n", "--fg-1", "var(--bg-hl)") in shared
    assert (".shell-case-notice", ".shell-case-notice", "--bad", "var(--bad-soft)") in shared
    trace = {(f, t) for f, _, t, _ in _pairs(SHEETS["trace_viewer.html"])}
    assert {(".pill.narration", "--fg-1"), (".pill.tool", "--neutral"), (".badge.refuted", "--bad")} <= trace
    config = {(f, s, t) for f, s, t, _ in _pairs(SHEETS["config.html"])}
    assert (".side-badge.warn", ".side-badge.warn", "--warn") in config
    assert ("button.btn:hover", '.pager-nav button.btn[aria-current="page"]', "--accent") in config


@pytest.mark.parametrize("theme", THEMES)
def test_text_on_a_solid_fill_clears_aa_in_both_themes(theme):
    pal = THEMES[theme][0]
    for fill in ["--accent", "--ok", "--bad", "--partial", "--fg-2"]:   # the fills that carry text
        r = _ratio(pal["--on-fill"], [x / 255 for x in pal[fill][:3]])
        assert r >= AA, f"{theme}: --on-fill on {fill}: {r:.2f}"


def test_no_fill_carries_a_fixed_text_colour():
    assert not re.search(r"background:\s*var\(--[\w-]+\)[^;}]*;[^}]*color:\s*#", CSS)

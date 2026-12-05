"""The HTML rendering of a report is inert.

A report quotes evidence, and evidence can carry HTML. The rendered file is
opened in a browser (a download from the dashboard, `atlas report --format
html`, an assembled .html), so markup from the text must show as text, a link
may only lead to a web or mail address or a place in the document, and the
page must run nothing and load nothing. Ordinary report Markdown renders as
the stock parser renders it. All content below is invented.
"""
import html
import logging
import random
import re
import sys
from html.parser import HTMLParser

import pytest

from agent import report
from agent.report import render_html

markdown = pytest.importorskip("markdown")


def _body(md: str) -> str:
    return render_html(md).split("<body>", 1)[1].rsplit("</body>", 1)[0]


def _tags(md: str) -> list[str]:
    """The markup the page carries; escaped text (&lt;...&gt;) is not markup."""
    return re.findall(r"<[^>]*>", _body(md))


def _stock(md: str) -> str:
    return markdown.markdown(md, extensions=["tables", "fenced_code"])


def _targets(page: str) -> list[tuple[str, str]]:
    """Every href and src of the page, decoded as a browser decodes them."""
    found: list[tuple[str, str]] = []

    class Collect(HTMLParser):
        def handle_starttag(self, tag, attrs):
            found.extend((k, v or "") for k, v in attrs if k in ("href", "src"))

    Collect(convert_charrefs=True).feed(page)
    return found


RAW_HTML = [
    "<script>alert(1)</script>",
    "Seen in the page: <img src=x onerror=alert(1)> here.",
    "<svg onload=alert(1)></svg>",
    "<style>body { background: url(javascript:alert(1)) }</style>",
    '<iframe src="https://203.0.113.9/"></iframe>',
    '<div onclick="alert(1)">\nblock\n</div>',
    '<a href="javascript:alert(1)">link</a>',
    '<form action="https://203.0.113.9/"><input name="pw"></form>',
]
REFUSED_LINKS = [
    "[a](javascript:alert(1))",
    "[a](JaVaScRiPt:alert(1))",
    "[a](jav&#x61;script:alert(1))",
    "[a](&#106;avascript:alert(1))",
    "[a](javascript&colon;alert(1))",
    "[a](java&Tab;script:alert(1))",
    "[a](<java\tscript:alert(1)>)",
    "[a](<javascript:alert(1)>)",
    "[a]( javascript:alert(1))",
    "[a][1]\n\n[1]: javascript:alert(1)",
    "[a](vbscript:msgbox(1))",
    "[a](data:text/html;base64,PHNjcmlwdD4=)",
    "[a](file:///etc/passwd)",
    "[a](ms-msdt:/id%20PCWDiagnostic)",
    "[a](search-ms:query=report)",
    "[a](//203.0.113.9/share)",
    "[a](\\\\\\\\203.0.113.9\\\\share)",
]
NESTED_LINKS = [
    "[*e* [a](/&Tab;/203.0.113.9/share)](#d)",
    "[`c` [a](\\&bsol;203.0.113.9\\share)](#d)",
    "[*e* [a](&sol;&sol;203.0.113.9/share)](#d)",
    "[*e* [a](/&#47;203.0.113.9/share)](#d)",
    "[*e* [a](/&NewLine;/203.0.113.9/share)](#d)",
    "[*e* [a](/&#9;/203.0.113.9/share)](#d)",
    "[*e* [a](java&Tab;script:alert(1)//203.0.113.9)](#d)",
    "- [x [a](/&Tab;/203.0.113.9/share)](#d)\n    - a sub-item",
]
REFUSED_IMAGES = [
    "![a](javascript:alert(1))",
    "![a](https://203.0.113.9/pixel.png)",
    "![a](//203.0.113.9/pixel.png)",
    "![a](data:image/svg+xml;base64,PHN2Zz4=)",
]


class TestMarkupFromTheTextIsText:
    @pytest.mark.parametrize("md", RAW_HTML)
    def test_raw_html_is_escaped(self, md):
        tags = _tags(md)
        assert all(t in ("<p>", "</p>") for t in tags), tags
        assert "&lt;" in _body(md)

    def test_an_event_handler_never_reaches_a_tag(self):
        md = ('<img src=x onerror=alert(1)> <a id="f-001" onclick="alert(1)">'
              '</a> <body onload=alert(1)>\n')
        assert not any(re.search(r"\son\w+\s*=", t) for t in _tags(md))

    def test_a_comment_is_dropped_even_one_that_ends_early(self):
        """`--!>` ends a comment in a browser; nothing of it is emitted."""
        body = _body("<!-- --!> <script>alert(1)</script> -->\n")
        assert "script" not in body
        assert _body("<!-- section:exec_summary status:current -->\n") \
            == "<p></p>"

    def test_the_writers_anchor_is_kept_and_nothing_else_of_its_kind(self):
        assert _tags('<a id="f-001"></a>\n') == ["<p>", '<a id="f-001">',
                                                "</a>", "</p>"]
        assert '<a id="f-1"' not in _body('<a id="f-1" title="x"></a>\n')


class TestTargets:
    @pytest.mark.parametrize("md", REFUSED_LINKS)
    def test_a_link_that_is_not_a_web_or_mail_address_loses_its_target(
            self, md):
        assert "<a>a</a>" in _body(md + "\n")

    @pytest.mark.parametrize("md", NESTED_LINKS)
    def test_a_link_inside_link_text_is_judged_as_the_browser_reads_it(
            self, md):
        """The parser reads an inner link in a later pass, when an entity in
        its target is still a placeholder; only the finished text shows the
        target a browser follows."""
        assert "203.0.113.9" not in _body(md + "\n")

    @pytest.mark.parametrize("md", REFUSED_IMAGES)
    def test_an_image_never_keeps_an_address(self, md):
        assert _tags(md + "\n") == ["<p>", '<img alt="a" />', "</p>"]

    @pytest.mark.parametrize(
        "md", REFUSED_LINKS + NESTED_LINKS + REFUSED_IMAGES + RAW_HTML)
    def test_every_target_left_is_one_a_browser_reads_as_allowed(self, md):
        """Read back the way a browser reads the page: references decoded,
        tab and newline removed, C0 controls and spaces trimmed."""
        for attr, value in _targets(render_html(md + "\n")):
            url = re.sub(r"[\t\n\r]", "", value).strip("\x00- ")
            assert not re.match(r"[/\\]{2}", url), (md, url)
            scheme = re.match(r"([A-Za-z][A-Za-z0-9+.-]*):", url)
            allowed = {"http", "https", "mailto"} if attr == "href" else set()
            assert scheme is None or scheme.group(1).lower() in allowed, \
                (md, url)

    @pytest.mark.parametrize("md, href", [
        ("[advisory](https://example.com/a?b=1&c=2)",
         "https://example.com/a?b=1&amp;c=2"),
        ("[plain](http://example.com/)", "http://example.com/"),
        ("[mail](mailto:jane.doe@example.com)", "mailto:jane.doe@example.com"),
        ("[4. Detailed Findings](#4-detailed-findings)", "#4-detailed-findings"),
        ("[timeline](analysis/master_timeline.tsv)",
         "analysis/master_timeline.tsv"),
    ])
    def test_web_mail_and_in_document_links_keep_their_target(self, md, href):
        assert f'href="{href}"' in _body(md + "\n")

    def test_autolinks_still_link(self):
        body = _body("<https://example.com/advisory> <jane.doe@example.com>\n")
        assert '<a href="https://example.com/advisory">' in body
        assert body.count("<a href=") == 2


ORDINARY = """# CASE-A Investigation Report

## 1. Executive Summary

Data left **CORP-DC01** via `rclone` to 203.0.113.7, see
[4. Detailed Findings](#4-detailed-findings) and the
[technique](https://attack.mitre.org/techniques/T1567/).

| Host | Address | Note |
|:-----|--------:|------|
| CORP-DC01 | 10.0.0.5 | *primary* |
| CORP-WS02 | 10.0.0.23 | |

<a id="f-001"></a>
### F-001 Exfiltration over HTTPS

- the archive was staged first
- then uploaded

1. first
2. second

```powershell
Get-Process | Where-Object { $_.Name -eq "rclone" }  # <script>quoted</script>
```

    indented code <b>quoted</b>

> Reported by jane.doe@example.com: "done"

Sources: <https://example.com/advisory>, <jane.doe@example.com>,
[timeline](analysis/master_timeline.tsv). &copy; 2031 &amp; a < b, x > y.

---
"""


class TestOrdinaryReports:
    def test_render_exactly_as_the_stock_parser(self):
        assert _body(ORDINARY) == _stock(ORDINARY)

    def test_the_page_runs_and_loads_nothing(self):
        page = render_html(ORDINARY, title="CASE-A report")
        assert ("<meta http-equiv='Content-Security-Policy' "
                "content=\"default-src 'none'; style-src 'unsafe-inline'; "
                "base-uri 'none'; form-action 'none'\">") in page
        assert "<title>CASE-A report</title>" in page

    def test_without_the_parser_the_text_is_escaped(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "markdown", None)
        page = render_html("<script>alert(1)</script>")
        assert "<pre>&lt;script&gt;alert(1)&lt;/script&gt;</pre>" in page
        assert "Content-Security-Policy" in page


def _spanning(md: str) -> str:
    """The same parser with a comment as one pattern that spans to its end:
    the reference for what a comment is and what is left of the text."""
    from markdown.inlinepatterns import InlineProcessor

    class Spanning(InlineProcessor):
        def handleMatch(self, m, data):
            return "", m.start(0), m.end(0)

    md_parser = report._parser(markdown)
    md_parser.inlinePatterns.deregister("html_comment")
    md_parser.inlinePatterns.register(
        Spanning(r"(?s)<!--.*?-->", md_parser), "html_comment", 89)
    return md_parser.convert(md)


# Pieces a comment can meet in a report: its own marks, code, emphasis,
# links, a table, a list, a quote, a fence, the writers' anchor, escapes.
_PIECES = ["<!--", "-->", "`", "x", " ", "\n", "*", "_", "[a](b)", "[", "](",
           ")", "<!-->", "--", "!", "<", ">", "\n\n", "- ",
           "| a | b |\n|---|---|\n", "    ", "**", "\\", "&amp;",
           '<a id="f-1"></a>', "```\n", "> "]


class TestComments:
    """A comment is found from its opener with one search for its end."""

    def test_an_opener_with_no_end_stays_text_and_closed_ones_are_dropped(self):
        assert _body("a <!-- gone --> b <!-- kept c\n") \
            == "<p>a  b &lt;!-- kept c</p>"
        assert _body("<!-- open\n\nnext <!-- x --> para\n") \
            == "<p>&lt;!-- open</p>\n<p>next  para</p>"
        assert _body("x <!-- a\nb --> y\n") == "<p>x  y</p>"
        assert _body("<!-->\n") == "<p>&lt;!--&gt;</p>"

    def test_random_texts_render_as_with_the_spanning_pattern(self):
        rnd = random.Random(7)
        with_opener = 0
        for _ in range(300):
            md = "".join(rnd.choice(_PIECES) for _ in range(rnd.randint(1, 40)))
            with_opener += "<!--" in md
            assert report._parser(markdown).convert(md) == _spanning(md), md
        assert with_opener > 100

    def test_openers_with_no_end_are_asked_about_once(self):
        """The answer for an opener with no end sends the inline loop to the
        end of the text, so a paragraph of such openers costs one search,
        not one scan of the rest of the block for each of them."""
        parser = report._parser(markdown)
        comment = parser.inlinePatterns["html_comment"]
        data = "a <!-- b <!-- c"
        opener = comment.getCompiledRegExp().search(data)
        assert opener.group(0) == "<!--"
        assert comment.handleMatch(opener, data) == (None, 2, len(data))
        asked = []
        handle = comment.handleMatch
        comment.handleMatch = lambda m, text: asked.append(m.start(0)) or handle(m, text)
        md = "text " + "<!-- a " * 2000 + "\n"
        assert parser.convert(md) == "<p>" + html.escape(md[:-1], quote=False) + "</p>"
        assert len(asked) == 1


def _nested_list(levels: int) -> str:
    return "\n".join(" " * (4 * i) + f"- item {i}" for i in range(levels)) + "\n"


class TestAReportTheParserCannotTake:
    """The export never fails on what the text contains: the page carries
    the Markdown text, escaped, under a note saying so."""

    @pytest.fixture
    def failing(self, monkeypatch):
        def install(exc: Exception) -> None:
            class Parser:
                def convert(self, text):
                    raise exc
            monkeypatch.setattr(report, "_parser", lambda module: Parser())
        return install

    def test_the_page_is_the_escaped_text_under_a_note(self, failing, caplog):
        failing(ValueError("bad block"))
        md = "# CASE-A\n\n<script>alert(1)</script> on CORP-DC01\n"
        with caplog.at_level(logging.WARNING, logger="agent.report"):
            page = render_html(md, title="CASE-A report")
        assert f"<p>{report._PLAIN_NOTE}</p>" in page
        assert f"<pre>{html.escape(md)}</pre>" in page
        assert "<script" not in page
        assert "Content-Security-Policy" in page and "<title>CASE-A report</title>" in page
        [record] = caplog.records
        assert record.levelname == "WARNING"
        assert "CASE-A report" in record.getMessage()
        assert "ValueError: bad block" in record.getMessage()
        assert record.exc_info, "an unexpected failure keeps its stack"

    def test_a_recursion_failure_is_logged_without_its_stack(self, failing, caplog):
        failing(RecursionError("maximum recursion depth exceeded"))
        with caplog.at_level(logging.WARNING, logger="agent.report"):
            page = render_html("- a\n")
        assert report._PLAIN_NOTE in page
        [record] = caplog.records
        assert "RecursionError: maximum recursion depth exceeded" in record.getMessage()
        assert not record.exc_info

    def test_lists_nested_past_the_parsers_recursion_still_export(self, caplog):
        """The real parser on a list nested 300 deep. Whether it renders
        that depth depends on the Markdown release, so both outcomes are
        held to the export's contract: a page that keeps every item, and a
        recursion failure logged without its stack. The fallback itself is
        pinned above with a parser that always fails."""
        md = _nested_list(300)
        with caplog.at_level(logging.WARNING, logger="agent.report"):
            page = render_html(md, title="CASE-A report")
        assert "Content-Security-Policy" in page
        if report._PLAIN_NOTE in page:
            assert f"<pre>{html.escape(md)}</pre>" in page
            [record] = caplog.records
            assert "RecursionError" in record.getMessage() and not record.exc_info
        else:
            assert all(f"item {i}<" in page or f"item {i}\n" in page for i in range(300))
            assert not caplog.records

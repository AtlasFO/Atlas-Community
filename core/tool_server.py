"""The FastMCP server every Atlas tool registers on.

fastmcp derives a tool's description from its docstring with a section
parser (Google, NumPy, Sphinx) and, on some versions, keeps only the text
before the first section it recognises. Atlas's parameter lines ("name:
text" with an indented continuation, moved into the schema by
core.tool_text.model_description) and "Returns:" blocks read as such
sections, so the description would be cut before Atlas sees it.
ToolServer states the description itself, as inspect.getdoc(fn): fastmcp
keeps an explicit description verbatim, so the whole docstring is what the
model reads on every fastmcp version.
"""
from __future__ import annotations

import inspect

from fastmcp import FastMCP


class ToolServer(FastMCP):
    """A FastMCP server whose tools are described by their whole docstring
    unless a description is passed explicitly."""

    def tool(self, name_or_fn=None, **kwargs):
        # The deferred forms (@tool(), @tool("name"), @tool(meta=...)) come
        # back here: fastmcp's own deferred decorator is bound to its
        # provider and would skip this override.
        if name_or_fn is None or isinstance(name_or_fn, str):
            named = {"name": name_or_fn} if name_or_fn else {}
            return lambda fn: self.tool(fn, **named, **kwargs)
        if kwargs.get("description") is None and inspect.isroutine(name_or_fn):
            kwargs["description"] = inspect.getdoc(name_or_fn) or None
        return super().tool(name_or_fn, **kwargs)

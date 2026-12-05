"""A tool is described by its whole docstring, whatever sections it holds.

fastmcp parses a docstring into sections and may keep only the text before
the first one it recognises; ToolServer states the description itself.
"""
import asyncio
import inspect

from fastmcp import FastMCP

from core.addons import Addon, tool
from core.tool_server import ToolServer
from core.tool_text import model_description


def _scan(path: str, rows: int = 10) -> str:
    """List a synthetic folder.

    path: the folder to list, relative to
        the case root.

    Args:
        rows: rows to return.

    Returns:
        A table of rows.

    The closing paragraph stays in the description.
    """
    return path


def _tools(srv) -> dict:
    return {t.name: t for t in asyncio.run(srv.list_tools())}


def test_every_decorator_form_keeps_the_whole_docstring():
    srv = ToolServer("demo")

    def scan_bare(path: str, rows: int = 10) -> str:
        return path

    scan_bare.__doc__ = _scan.__doc__
    plain = srv.tool()(_scan)
    named = srv.tool("scan_named")(_scan)
    with_meta = srv.tool(name="scan_meta", meta={"k": "v"})(_scan)
    assert all(r is _scan for r in (plain, named, with_meta))
    assert srv.tool(scan_bare) is scan_bare
    tools = _tools(srv)
    assert set(tools) == {"_scan", "scan_named", "scan_meta", "scan_bare"}
    for t in tools.values():
        assert t.description == inspect.getdoc(_scan)
    assert "The closing paragraph" in tools["scan_meta"].description
    # The deferred forms forward every keyword, not the name alone.
    assert (tools["scan_meta"].meta or {}).get("k") == "v"


def test_an_explicit_description_wins():
    srv = ToolServer("demo")
    srv.tool(description="Stated text.")(_scan)
    assert _tools(srv)["_scan"].description == "Stated text."


def test_an_empty_docstring_keeps_no_description():
    srv = ToolServer("demo")

    def bare(x: int) -> int:
        return x

    srv.tool()(bare)
    assert _tools(srv)["bare"].description is None


def test_an_addon_tool_keeps_its_whole_docstring():
    class Demo(Addon):
        name = "demo"

        @tool()
        def scan(self, path: str, rows: int = 10) -> str:
            """List a synthetic folder.

            Args:
                rows: rows to return.

            Returns:
                A table of rows.
            """
            return path

    root = ToolServer("root")
    Demo().register(root)
    (listed,) = _tools(root).values()
    assert listed.description == inspect.getdoc(Demo.scan)


def test_a_parameter_text_the_server_also_parsed_is_sent_once():
    srv = ToolServer("demo")
    srv.tool()(_scan)
    t = _tools(srv)["_scan"]
    body, schema = model_description(t.description, t.parameters)
    sent = body + " ".join(str(p.get("description", "")) for p in schema["properties"].values())
    assert sent.count("rows to return") == 1
    assert schema["properties"]["path"]["description"] == "the folder to list, relative to the case root."
    assert "The closing paragraph" in body


def test_every_server_of_the_registry_describes_its_tools_by_their_docstring():
    import server
    servers = {k: v for k, v in vars(server).items() if isinstance(v, FastMCP)}
    assert "mcp" in servers and len(servers) > 1
    assert [k for k, v in servers.items() if not isinstance(v, ToolServer)] == []
    checked = 0
    for srv in servers.values():
        for t in asyncio.run(srv.list_tools()):
            fn = getattr(t, "fn", None)
            if fn is None:
                continue  # the root's view of a mounted tool
            checked += 1
            assert t.description == (inspect.getdoc(fn) or None), t.name
            described = [p for p, s in (t.parameters.get("properties") or {}).items()
                         if isinstance(s, dict) and "description" in s]
            assert described == [], (
                f"{t.name}: parameter text has one source, the docstring's "
                f"'name: text' lines that model_description moves; a schema "
                f"description on {described} would be sent as a second copy")
    assert checked > 100

"""Tests for NarrationMiddleware._note extraction and logging."""
import pytest
from unittest.mock import patch, MagicMock, AsyncMock



def _patch_log():
    """MagicMock log that does not spuriously trip inventory / DAIR latch."""
    mock_log = MagicMock()
    mock_log.case_dir.return_value = None
    mock_log.deferred_backlog_status.return_value = {
        "latched": False, "open": 0, "cap": 50, "hysteresis": 10,
    }
    mock_log._entries = []
    return mock_log


@pytest.fixture
def mock_context():
    from mcp import types as mt
    msg = MagicMock(spec=mt.CallToolRequestParams)
    msg.name = "_note_test_tool"
    msg.arguments = {}
    msg.model_copy = lambda update=None: MagicMock(
        name=msg.name,
        arguments=(update or {}).get("arguments", {}),
    )
    ctx = MagicMock()
    ctx.message = msg
    ctx.copy = lambda **kw: MagicMock(message=kw.get("message", msg))
    return ctx


@pytest.mark.asyncio
async def test_note_extracted_and_logged(mock_context):
    # Use a non-path arg so discovery-first does not refuse a missing file.
    mock_context.message.arguments = {"pid": 42, "_note": "my narration"}
    call_next = AsyncMock(return_value="tool_result")
    mock_log = _patch_log()
    with patch("core.execution_log.log", mock_log):
        from core.middleware import NarrationMiddleware
        await NarrationMiddleware().on_call_tool(mock_context, call_next)
    # Middleware now passes input_call_ids=[_last_dair_cid] for lineage.
    call_args = mock_log.record_agent_message.call_args
    assert call_args is not None
    assert call_args.args[0] == "my narration"


@pytest.mark.asyncio
async def test_note_stripped_before_tool_sees_it(mock_context):
    mock_context.message.arguments = {"pid": 1234, "_note": "narration"}
    captured = {}

    async def capture(ctx):
        captured["args"] = ctx.message.arguments
        return "ok"

    with patch("core.execution_log.log", _patch_log()):
        from core.middleware import NarrationMiddleware
        await NarrationMiddleware().on_call_tool(mock_context, capture)
    assert "_note" not in (captured.get("args") or {})


@pytest.mark.asyncio
async def test_no_note_passes_through(mock_context):
    mock_context.message.arguments = {"pid": 5678}
    call_next = AsyncMock(return_value="ok")
    mock_log = _patch_log()
    with patch("core.execution_log.log", mock_log):
        from core.middleware import NarrationMiddleware
        await NarrationMiddleware().on_call_tool(mock_context, call_next)
    mock_log.record_agent_message.assert_not_called()


@pytest.mark.asyncio
async def test_record_agent_message_tool_skipped(mock_context):
    mock_context.message.name = "misc_record_agent_message"
    mock_context.message.arguments = {"content": "x", "_note": "should not double-log"}
    call_next = AsyncMock(return_value="ok")
    mock_log = _patch_log()
    with patch("core.execution_log.log", mock_log):
        from core.middleware import NarrationMiddleware
        await NarrationMiddleware().on_call_tool(mock_context, call_next)
    mock_log.record_agent_message.assert_not_called()


# ── the arguments a call's record keeps (core.execution_log.args_record) ──

def _stamped_args(args, tool="tsk_tsk_fls"):
    from core.middleware import _stamp_call
    log = MagicMock()
    _stamp_call(log, [7], {"success": True}, args, tool)
    texts = [c.kwargs["args"] for c in log.annotate_tool_call.call_args_list if "args" in c.kwargs]
    assert len(texts) == 1
    return texts[0]


def test_a_key_sorted_past_a_long_path_survives_the_record():
    """Keys-sorted JSON puts offset_sectors after image: a path of a few
    hundred characters pushed it past the old 400-character cut, and every
    reader of the record lost the offset. The record parses whole."""
    import json
    args = {"image": "evidence/CORP-WS01/" + "a" * 420 + ".dd", "offset_sectors": 2048}
    text = _stamped_args(args)
    assert len(text) > 400
    assert json.loads(text) == args


def test_a_pathological_argument_is_cut_at_the_trace_bound():
    from core.execution_log import TRACE_ARGS_CHARS
    text = _stamped_args({"pattern": "x" * 10_000, "path": "evidence/CORP-WS01/log.txt"})
    assert len(text) == TRACE_ARGS_CHARS


def test_a_short_record_is_the_sorted_dump_unchanged():
    import json
    args = {"offset_sectors": 63, "image": "evidence/CORP-WS01/disk.dd"}
    assert _stamped_args(args) == json.dumps(args, sort_keys=True, default=str)

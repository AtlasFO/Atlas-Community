"""The analyst's prompt-cache keep-warm (agent/llm.py _KeepWarm): an opted
Messages request whose profile states a cache lifetime is pinged with a
one-token copy of its body before the entry ends. Synthetic data only; the
timer is a recorder fired by hand."""
from __future__ import annotations

import contextlib
import copy
import json
import sqlite3
from types import SimpleNamespace

import pytest

from agent import llm
from agent.llm import ChatResponse, ToolCall
from agent.loop import Agent
from core import usage_ledger

SYSTEM = {"role": "system", "content": "You are a forensic analyst on case CASE-A."}
BRIEF = {"role": "user", "content": "Brief: host CORP-WS01, user jane.doe, 2031-03-01."}
NUDGE = {"role": "user", "content": "Record what bears on the case."}
TOOLS = [{"type": "function", "function": {"name": "list_processes", "description": "List processes.",
                                           "parameters": {"type": "object", "properties": {
                                               "image": {"type": "string"}}}}}]


def _history(image="m.img"):
    return [SYSTEM, BRIEF,
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "toolu_1", "type": "function",
                 "function": {"name": "list_processes", "arguments": {"image": image}}}]},
            {"role": "tool", "tool_call_id": "toolu_1", "content": "pid 4 System"},
            NUDGE]


def _ev(kind, **data):
    return [f"event: {kind}", "data: " + json.dumps({"type": kind, **data})]


STREAM = [
    *_ev("message_start", message={"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-x",
                                   "content": [], "usage": {"input_tokens": 100, "cache_creation_input_tokens": 9000,
                                                            "cache_read_input_tokens": 0, "output_tokens": 1}}),
    *_ev("content_block_start", index=0, content_block={"type": "text", "text": ""}),
    *_ev("content_block_delta", index=0, delta={"type": "text_delta", "text": "Reading."}),
    *_ev("content_block_stop", index=0),
    *_ev("message_delta", delta={"stop_reason": "end_turn", "stop_sequence": None}, usage={"output_tokens": 5}),
    *_ev("message_stop"),
]
PING_BODY = {"type": "message", "id": "msg_p", "model": "claude-x", "stop_reason": "max_tokens",
             "content": [{"type": "text", "text": "R"}],
             "usage": {"input_tokens": 40, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 9000,
                       "output_tokens": 1}}


class _Stream:
    def __init__(self, st, lines, status=200, ctype="text/event-stream", text=""):
        self.st, self.lines, self.status_code, self.text = st, lines, status, text
        self.headers = {"content-type": ctype}

    def iter_lines(self):
        if self.st.during_stream:
            self.st.during_stream()
        return iter(self.lines)

    def read(self):
        return b""


class _Post:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self._body, self.text = status, body or PING_BODY, text

    def json(self):
        return self._body


@pytest.fixture
def wire(monkeypatch, tmp_path):
    monkeypatch.setenv("ATLAS_LLM_KEEP_WARM", "1")
    monkeypatch.setenv("ATLAS_LLM_COMPAT_CACHE", str(tmp_path / "compat.json"))
    monkeypatch.setenv("ATLAS_AGENT_INPUT_TPM", "0")
    monkeypatch.setenv("ATLAS_PROVIDERS", "claude-a")
    monkeypatch.setenv("ATLAS_PROVIDER_CLAUDE_A_BASE_URL", "https://api.anthropic.com/v1")
    monkeypatch.setenv("ATLAS_PROVIDER_CLAUDE_A_PRESET", "anthropic")
    monkeypatch.setenv("ATLAS_PROVIDER_CLAUDE_A_MODEL", "claude-x")
    monkeypatch.setenv("ATLAS_PROVIDER_CLAUDE_A_API_KEY", "k-test")
    llm.clear_api_compat_cache(memory_only=True)
    st = SimpleNamespace(sent=[], replies=[], pings=[], ping_replies=[], timers=[], during_stream=None)

    class Timer:
        def __init__(self, interval, fn, args=()):
            self.interval, self.fn, self.args = interval, fn, args
            self.cancelled = self.started = False
            st.timers.append(self)

        def start(self):
            self.started = True

        def cancel(self):
            self.cancelled = True

        def fire(self):
            self.fn(*self.args)

    monkeypatch.setattr(llm._KeepWarm, "timer", Timer)

    @contextlib.contextmanager
    def stream(method, url, json=None, headers=None, timeout=None):
        st.sent.append(copy.deepcopy(json))
        yield st.replies.pop(0) if st.replies else _Stream(st, STREAM)

    def post(url, content=None, headers=None, timeout=None, json=None):
        st.pings.append({"url": url, "body": __import__("json").loads(content), "headers": dict(headers),
                         "timeout": timeout})
        item = st.ping_replies.pop(0) if st.ping_replies else _Post()
        if isinstance(item, BaseException):
            raise item
        return item

    monkeypatch.setattr(llm.httpx, "stream", stream)
    monkeypatch.setattr(llm.httpx, "post", post)
    return st


def _rows():
    conn = sqlite3.connect(str(usage_ledger.db_path()))
    try:
        return conn.execute("select case_id, role, status, cached_tokens from llm_usage order by rowid").fetchall()
    finally:
        conn.close()


def _chat(client, messages=None, **kw):
    with usage_ledger.context(case_id="CASE-A", run_id="run-1"):
        return client.chat(messages or _history(), tools=TOOLS, role="agent", **kw)


def _tool_use(body):
    return next(b for m in body["messages"] for b in m["content"] if b.get("type") == "tool_use")


def _marks(body):
    return json.dumps(body).count('"cache_control"')


def test_the_stop_count_is_the_literal_of_the_vendor_ratio():
    assert llm.KEEP_WARM_MAX_PINGS == 11 and llm.KEEP_WARM_MARGIN_SECONDS == 30.0


def test_an_opted_request_is_pinged_while_its_stream_is_open(wire, monkeypatch):
    client = llm.LLMHubClient(provider="claude-a")

    def ping_now():
        assert len(wire.timers) == 1 and 269.0 < wire.timers[0].interval <= 270.0
        monkeypatch.setenv("ATLAS_PROVIDER_CLAUDE_A_API_KEY", "k-rotated")
        wire.timers[0].fire()
    wire.during_stream = ping_now
    _chat(client, keep_warm=True)
    totals = (client.total_input_tokens, client.total_cached_tokens, len(client._spend))
    sent = wire.sent[0]
    assert sent["stream"] is True and _marks(sent) == 3
    ping = wire.pings[0]
    assert ping["url"] == "https://api.anthropic.com/v1/messages"
    assert ping["body"] == {**{k: v for k, v in sent.items() if k != "stream"}, "max_tokens": 1}
    assert _marks(ping["body"]) == 3
    assert ping["headers"]["x-api-key"] == "k-rotated" and ping["timeout"] == llm.KEEP_WARM_TIMEOUT
    assert _rows() == [("CASE-A", "agent_keep_warm", "ok", 9000), ("CASE-A", "agent", "ok", 0)]
    assert (client.total_input_tokens, client.total_cached_tokens, len(client._spend)) == totals
    assert wire.timers[-1] is not wire.timers[0] and 269.0 < wire.timers[-1].interval <= 270.0


def test_the_body_is_serialized_when_armed(wire):
    client = llm.LLMHubClient(provider="claude-a")
    history = _history()
    _chat(client, history, keep_warm=True)
    history[2]["tool_calls"][0]["function"]["arguments"]["image"] = "other.img"
    TOOLS[0]["function"]["parameters"]["properties"]["image"]["type"] = "integer"
    try:
        wire.timers[0].fire()
    finally:
        TOOLS[0]["function"]["parameters"]["properties"]["image"]["type"] = "string"
    body = wire.pings[0]["body"]
    assert _tool_use(body)["input"] == {"image": "m.img"}
    assert body["tools"][0]["input_schema"]["properties"]["image"]["type"] == "string"


def test_a_second_opted_request_rearms_and_an_unopted_one_leaves_the_cycle(wire):
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    first = wire.timers[0]
    _chat(client, [SYSTEM, BRIEF])                               # a helper call: not opted
    assert len(wire.timers) == 1 and not first.cancelled
    _chat(client, _history("n.img"), keep_warm=True)
    assert first.cancelled and len(wire.timers) == 2
    first.fire()                                                 # a stale timer pings nothing
    assert wire.pings == []
    wire.timers[1].fire()
    assert _tool_use(wire.pings[0]["body"])["input"] == {"image": "n.img"}


def test_a_refused_request_never_arms_and_the_adapted_one_does(wire):
    refused = ('{"type":"error","error":{"type":"invalid_request_error","message":"output_config.effort '
               '\'xhigh\' is not supported when thinking is disabled on this model. Use effort \'high\' or '
               'below, or enable thinking."}}')
    wire.replies = [_Stream(wire, [], status=400, ctype="application/json", text=refused)]
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True, level="xhigh")
    assert len(wire.sent) == 2 and wire.sent[0] != wire.sent[1] and len(wire.timers) == 1
    wire.timers[0].fire()
    assert wire.pings[0]["body"] == {**{k: v for k, v in wire.sent[1].items() if k != "stream"}, "max_tokens": 1}


@pytest.mark.parametrize("env, dialect, armed", [
    ({}, "messages", 1),
    ({"ATLAS_PROVIDER_CLAUDE_A_PRESET": "custom", "ATLAS_PROVIDER_CLAUDE_A_BASE_URL": "https://gw.example.com/v1"},
     "chat", 0),
    ({"ATLAS_PROVIDER_CLAUDE_A_PRESET": "custom", "ATLAS_PROVIDER_CLAUDE_A_BASE_URL": "https://gw.example.com/v1",
      "ATLAS_PROVIDER_CLAUDE_A_API": "messages"}, "messages", 0),
    ({"ATLAS_PROVIDER_CLAUDE_A_API": "chat"}, "chat", 0),
    ({"ATLAS_PROVIDER_CLAUDE_A_KEEP_WARM": "0"}, "messages", 0),
    ({"ATLAS_LLM_KEEP_WARM": "0"}, "messages", 0),
], ids=["posted-messages-arms", "chat-dialect", "messages-on-a-profile-without-a-lifetime", "anthropic-on-chat",
        "instance-off", "global-off"])
def test_only_the_profile_lifetime_the_dialect_and_both_switches_arm(wire, monkeypatch, env, dialect, armed):
    """A Messages request on a profile that states no lifetime (an instance
    with _API=messages, a gateway) never arms; a posted (unstreamed)
    Messages request on the anthropic profile does."""
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("ATLAS_LLM_STREAM", "0")
    client = llm.LLMHubClient(provider="claude-a")
    assert client._dialect() == dialect
    body = PING_BODY if dialect == "messages" else {
        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
    monkeypatch.setattr(llm.httpx, "post", lambda url, **k: _Post(body=body))
    _chat(client, keep_warm=True)
    assert len(wire.timers) == armed


def test_the_cycle_ends_at_its_stop_count_and_a_new_request_starts_one(wire):
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    for _ in range(llm.KEEP_WARM_MAX_PINGS):
        wire.timers[-1].fire()
    assert len(wire.pings) == llm.KEEP_WARM_MAX_PINGS and len(wire.timers) == llm.KEEP_WARM_MAX_PINGS
    assert client.keep_warm_events() == [{"reason": "stop_count", "status": 200, "pings": 11, "error": "",
                                          "role": "agent_keep_warm", "model": "claude-x"}]
    assert client.keep_warm_events() == []
    _chat(client, keep_warm=True)
    assert len(wire.timers) == llm.KEEP_WARM_MAX_PINGS + 1


@pytest.mark.parametrize("outcome, reason, status", [
    (_Post(status=529, text="overloaded"), "status", 529),
    (llm.httpx.ConnectError("refused"), "error", None),
])
def test_a_failed_ping_ends_its_cycle_with_one_event_and_a_lost_row(wire, outcome, reason, status):
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    wire.ping_replies = [outcome]
    wire.timers[0].fire()
    assert len(wire.timers) == 1
    events = client.keep_warm_events()
    assert [(e["reason"], e["status"], e["pings"]) for e in events] == [(reason, status, 1)]
    assert _rows()[-1] == ("CASE-A", "agent_keep_warm", "lost", 0)


@pytest.mark.parametrize("usage, rearmed", [
    ({"input_tokens": 9040, "output_tokens": 1}, False),                    # nothing cached
    (None, False),                                                          # no usage at all
    ({"input_tokens": 40, "cache_creation_input_tokens": 9000, "output_tokens": 1}, True),  # rewrote it
])
def test_a_ping_that_touched_no_cache_ends_its_cycle(wire, usage, rearmed):
    """An endpoint that bills the ping but caches nothing keeps nothing warm:
    one paid ping per gap, not KEEP_WARM_MAX_PINGS. A ping that wrote the
    entry again keeps the cycle (its write is paid)."""
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    body = {k: v for k, v in PING_BODY.items() if k != "usage"}
    if usage is not None:
        body["usage"] = usage
    wire.ping_replies = [_Post(body=body)]
    wire.timers[0].fire()
    assert (len(wire.timers) == 2) is rearmed
    events = client.keep_warm_events()
    assert [(e["reason"], e["status"], e["pings"]) for e in events] == ([] if rearmed else [("uncached", 200, 1)])
    assert _rows()[-1][1:3] == ("agent_keep_warm", "ok")


def test_the_ping_records_under_the_arming_calls_context(wire, monkeypatch):
    monkeypatch.setenv(usage_ledger.ENV_CONTEXT, json.dumps({"case_id": "CASE-ENV", "run_id": "r"}))
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    wire.timers[0].fire()                                         # outside the with block
    assert [r[:2] for r in _rows()] == [("CASE-A", "agent"), ("CASE-A", "agent_keep_warm")]


def test_stop_cancels_the_cycle(wire):
    client = llm.LLMHubClient(provider="claude-a")
    _chat(client, keep_warm=True)
    client.stop_keep_warm()
    assert wire.timers[0].cancelled
    wire.timers[0].fire()
    assert wire.pings == []


def test_the_next_ping_is_timed_from_the_last_pings_own_send(wire, monkeypatch):
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(llm, "time", SimpleNamespace(monotonic=lambda: clock.now))

    def slow_ping(*a, **k):
        clock.now += 40.0
        return _Post()
    monkeypatch.setattr(llm.httpx, "post", slow_ping)
    slot = llm._KeepWarm()
    slot.arm("https://api.anthropic.com/v1/messages", {"model": "m", "max_tokens": 9, "stream": True},
             sent=1000.0, interval=270.0, headers=dict, ledger={"role": "agent_keep_warm", "provider": "p",
                                                               "model": "m"})
    assert wire.timers[0].interval == 270.0
    clock.now = 1270.0
    wire.timers[0].fire()                                         # sent at 1270, answered at 1310
    assert wire.timers[1].interval == 230.0                       # due at 1270 + 270


# ── the loop's side ──────────────────────────────────────────────────────

class _Toolbox:
    def openai_tools(self):
        return TOOLS

    def namespace_summary(self):
        return ""


class _Client:
    model = "fake-model"
    base_url = "http://fake"
    total_input_tokens = total_output_tokens = 0

    def __init__(self, events=()):
        self.calls, self.stops, self._events = [], 0, list(events)
        self.ladder_events, self.transport_events = [], []

    def chat(self, messages, tools=None, role=None, keep_warm=False, **kw):
        self.calls.append({"messages": messages, "tools": tools, "keep_warm": keep_warm, **kw})
        return ChatResponse(content="", tool_calls=[ToolCall(id="c1", name="list_processes", arguments={})],
                            finish_reason="tool_calls", input_tokens=1, output_tokens=1)

    def stop_keep_warm(self):
        self.stops += 1

    def keep_warm_events(self):
        out, self._events = self._events, []
        return out


@pytest.fixture
def agent(tmp_path):
    def make(**kw):
        client = _Client(**kw)
        a = Agent(client, _Toolbox(), case_dir=tmp_path, quiet=True)
        a.messages = [{"role": "system", "content": "sys"}, {"role": "user", "content": "brief"}]
        a._events = []
        a._log = lambda rec: a._events.append(dict(rec))
        return a, client
    return make


def test_only_the_conversation_loops_standard_request_opts_in(agent):
    a, client = agent()
    a._chat_waf_tolerant()                                        # chat mode: the flag is off
    a._keep_warm_turns = True
    a._chat_waf_tolerant()
    a._tool_choice_next = "required"
    a._chat_waf_tolerant()                                        # a one-off ask
    a._escape_messages = [{"role": "user", "content": "short"}]
    a._chat_waf_tolerant()                                        # the escape's shortened copy
    a._escape_messages, a._escape_kw = None, {"_no_tools": True}
    a._chat_waf_tolerant()                                        # the escape without tools
    assert [c["keep_warm"] for c in client.calls] == [False, True, False, False, False]


def test_run_turns_opts_in_and_run_ends_it_in_its_finally(agent, monkeypatch):
    a, client = agent()
    monkeypatch.setattr(Agent, "_call_memo", property(lambda self: (_ for _ in ()).throw(LookupError("x"))),
                        raising=False)
    with pytest.raises(LookupError):
        a._run_turns()
    assert a._keep_warm_turns is True
    monkeypatch.setattr(a, "_loop_mode_refusal", lambda mode: "")
    monkeypatch.setattr(a, "_run_setup", lambda *args: None)

    def turns():
        a._keep_warm_turns = True
        raise RuntimeError("turn failed")
    monkeypatch.setattr(a, "_run_turns", turns)
    with pytest.raises(RuntimeError):
        a.run("sys", "brief")
    assert a._keep_warm_turns is False and client.stops == 1


def test_run_end_stops_the_cycle_and_ended_cycles_reach_the_trace(agent, monkeypatch):
    ended = {"reason": "status", "status": 529, "pings": 1, "error": "overloaded",
             "role": "agent_keep_warm", "model": "fake-model"}
    a, client = agent(events=[ended])
    a._keep_warm_turns = True
    monkeypatch.setattr(Agent, "_call_memo", property(lambda self: (_ for _ in ()).throw(LookupError("x"))),
                        raising=False)
    with pytest.raises(LookupError):
        a._run_end(3, "finished", "")
    assert a._keep_warm_turns is False and client.stops == 1
    assert a._events == [{"event": "keep_warm_ended", **ended}]

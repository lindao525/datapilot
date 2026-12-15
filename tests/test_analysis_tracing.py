"""Real in-memory LangGraph runs; no model, database, or tracing network calls."""

import os
import socket
from contextvars import ContextVar
from typing import TypedDict

import anyio
import pytest
import requests
from langchain_core.callbacks.base import BaseCallbackHandler
from langchain_core.callbacks.manager import CallbackManager
from langchain_core.runnables.config import var_child_runnable_config
from langchain_core.tracers import context as tracer_context
from langchain_core.tracers.langchain import LangChainTracer
from langgraph.graph import END, START, StateGraph
from langsmith import Client, get_tracing_context, tracing_context

from datapilot.analysis.tracing import isolated_tracing
from datapilot.semantic.errors import SemanticError


class State(TypedDict):
    value: int


class ForbiddenCallback(BaseCallbackHandler):
    raise_error = True

    def on_chain_start(self, *args, **kwargs):
        raise AssertionError("An ambient callback reached the analysis graph")


@pytest.fixture(autouse=True)
def clean_tracing_environment(monkeypatch):
    for name in ("LANGCHAIN_TRACING", "LANGCHAIN_HANDLER"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def forbidden_cloud(monkeypatch):
    attempts = []
    socket_connect = socket.socket.connect

    def forbidden(*args, **kwargs):
        attempts.append("external tracing or network")
        raise AssertionError("External tracing is forbidden in this test")

    def connect(sock, address):
        # Windows asyncio builds its private self-pipe with a loopback socketpair.
        # HTTP sends are still forbidden, including a local tracing endpoint.
        if isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}:
            return socket_connect(sock, address)
        return forbidden(sock, address)

    monkeypatch.setattr(LangChainTracer, "__init__", forbidden)
    monkeypatch.setattr(Client, "__init__", forbidden)
    monkeypatch.setattr(Client, "request_with_retries", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)
    monkeypatch.setattr(socket.socket, "connect", connect)
    return attempts


def graph():
    async def increment(state):
        assert get_tracing_context()["enabled"] is False
        assert get_tracing_context()["parent"] is None
        assert tracer_context.tracing_v2_callback_var.get() is None
        await anyio.sleep(0)
        return {"value": state["value"] + 1}

    builder = StateGraph(State)
    builder.add_node("increment", increment)
    builder.add_edge(START, "increment")
    builder.add_edge("increment", END)
    return builder.compile()


@pytest.mark.parametrize(
    "variables",
    [
        {"LANGSMITH_TRACING": "true"},
        {"LANGCHAIN_TRACING_V2": "true"},
        {"LANGSMITH_TRACING": "true", "LANGCHAIN_TRACING_V2": "true"},
    ],
)
def test_real_graph_disables_environment_tracing(monkeypatch, forbidden_cloud, variables):
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    before = dict(os.environ)

    async def invoke():
        with isolated_tracing():
            return await graph().ainvoke({"value": 4}, config={"callbacks": []})

    assert anyio.run(invoke) == {"value": 5}
    assert forbidden_cloud == []
    assert dict(os.environ) == before


def test_inherited_tracer_callback_manager_and_collector_are_cleared(forbidden_cloud):
    sentinel = ForbiddenCallback()
    inherited = {"callbacks": CallbackManager([sentinel]), "tags": ["private"]}
    tracer_token = tracer_context.tracing_v2_callback_var.set(sentinel)
    collector_token = tracer_context.run_collector_var.set(sentinel)
    config_token = var_child_runnable_config.set(inherited)
    try:

        async def invoke():
            with isolated_tracing():
                assert var_child_runnable_config.get() is None
                assert tracer_context.run_collector_var.get() is None
                return await graph().ainvoke({"value": 8}, config={"callbacks": []})

        assert anyio.run(invoke) == {"value": 9}
        assert tracer_context.tracing_v2_callback_var.get() is sentinel
        assert tracer_context.run_collector_var.get() is sentinel
        assert var_child_runnable_config.get() is inherited
        assert forbidden_cloud == []
    finally:
        var_child_runnable_config.reset(config_token)
        tracer_context.run_collector_var.reset(collector_token)
        tracer_context.tracing_v2_callback_var.reset(tracer_token)


def test_registered_callback_context_is_cleared_and_restored(monkeypatch, forbidden_cloud):
    variable = ContextVar("test_external_callback", default=None)
    sentinel = ForbiddenCallback()
    token = variable.set(sentinel)
    monkeypatch.setattr(
        tracer_context,
        "_configure_hooks",
        [*tracer_context._configure_hooks, (variable, True, None, None)],
    )
    try:

        async def invoke():
            with isolated_tracing():
                assert variable.get() is None
                return await graph().ainvoke({"value": 1}, config={"callbacks": []})

        assert anyio.run(invoke) == {"value": 2}
        assert variable.get() is sentinel
        assert forbidden_cloud == []
    finally:
        variable.reset(token)


@pytest.mark.parametrize("name", ["LANGCHAIN_TRACING", "LANGCHAIN_HANDLER"])
@pytest.mark.parametrize("value", ["true", "false", "False", "0", " ", "private-value"])
def test_legacy_configuration_is_rejected_before_work(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    before = dict(os.environ)
    sentinel = object()
    token = tracer_context.tracing_v2_callback_var.set(sentinel)
    entered = False
    try:
        with pytest.raises(SemanticError) as captured, isolated_tracing():
            entered = True
        assert not entered
        assert captured.value.code == "graph_tracing_configuration"
        assert captured.value.status == 503
        assert captured.value.details == {}
        assert name not in str(captured.value.public())
        if value == "private-value":
            assert value not in str(captured.value.public())
        assert tracer_context.tracing_v2_callback_var.get() is sentinel
        assert dict(os.environ) == before
    finally:
        tracer_context.tracing_v2_callback_var.reset(token)


@pytest.mark.parametrize("name", ["LANGCHAIN_TRACING", "LANGCHAIN_HANDLER"])
def test_empty_legacy_environment_is_allowed(monkeypatch, name):
    monkeypatch.setenv(name, "")
    with isolated_tracing():
        assert get_tracing_context()["enabled"] is False
    assert os.environ[name] == ""


def test_environment_created_hook_is_rejected_without_constructing(monkeypatch, forbidden_cloud):
    variable = ContextVar("test_environment_callback", default=None)
    name = "DATAPILOT_TEST_EXTERNAL_CALLBACK"
    monkeypatch.setenv(name, "true")
    hooks = [*tracer_context._configure_hooks, (variable, True, ForbiddenCallback, name)]
    monkeypatch.setattr(tracer_context, "_configure_hooks", hooks)
    before = dict(os.environ)
    with pytest.raises(SemanticError) as captured, isolated_tracing():
        pytest.fail("An environment-created callback must fail before entering")
    assert captured.value.code == "graph_tracing_configuration"
    assert forbidden_cloud == []
    assert dict(os.environ) == before


def test_context_and_environment_restore_after_exception(monkeypatch):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    before = dict(os.environ)
    sentinel = object()
    token = tracer_context.tracing_v2_callback_var.set(sentinel)
    try:
        with tracing_context(enabled=True, parent=False, metadata={"outside": "private"}):
            previous = get_tracing_context()
            with pytest.raises(RuntimeError, match="graph failure"), isolated_tracing():
                raise RuntimeError("graph failure")
            assert get_tracing_context() == previous
            assert tracer_context.tracing_v2_callback_var.get() is sentinel
        assert dict(os.environ) == before
    finally:
        tracer_context.tracing_v2_callback_var.reset(token)


def test_nested_context_restores_parent_state():
    with isolated_tracing():
        previous = get_tracing_context()
        with isolated_tracing():
            assert get_tracing_context()["enabled"] is False
        assert get_tracing_context() == previous


def test_concurrent_task_contexts_remain_independent(monkeypatch, forbidden_cloud):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    before = dict(os.environ)
    sentinel = ForbiddenCallback()

    async def run():
        entered = anyio.Event()
        observed = anyio.Event()
        result = {}

        async def isolated():
            token = tracer_context.tracing_v2_callback_var.set(sentinel)
            try:
                with isolated_tracing():
                    entered.set()
                    await observed.wait()
                    result["graph"] = await graph().ainvoke({"value": 11}, config={"callbacks": []})
                assert tracer_context.tracing_v2_callback_var.get() is sentinel
            finally:
                tracer_context.tracing_v2_callback_var.reset(token)

        async def observer():
            token = tracer_context.tracing_v2_callback_var.set(sentinel)
            try:
                with tracing_context(enabled=True, parent=False):
                    await entered.wait()
                    assert tracer_context.tracing_v2_callback_var.get() is sentinel
                    assert get_tracing_context()["enabled"] is True
                    assert dict(os.environ) == before
                    observed.set()
                    await anyio.sleep(0)
                    assert tracer_context.tracing_v2_callback_var.get() is sentinel
                    assert get_tracing_context()["enabled"] is True
            finally:
                tracer_context.tracing_v2_callback_var.reset(token)

        async with anyio.create_task_group() as group:
            group.start_soon(isolated)
            group.start_soon(observer)
        assert result == {"graph": {"value": 12}}

    anyio.run(run)
    assert forbidden_cloud == []
    assert dict(os.environ) == before

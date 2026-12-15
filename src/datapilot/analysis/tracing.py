"""Keep analysis graphs local even when their caller enables cloud tracing."""

import os
from collections.abc import Iterator
from contextlib import contextmanager

from langchain_core.runnables.config import var_child_runnable_config
from langchain_core.tracers import context as tracer_context
from langsmith import tracing_context

from datapilot.semantic.errors import SemanticError


@contextmanager
def isolated_tracing() -> Iterator[None]:
    """Suppress ambient tracing/callbacks without changing process environment.

    The service must enter this context before starting its graph or any side
    effect, and supply its own graph config with ``callbacks=[]``. A disabled
    LangSmith context alone does not suppress inherited LangChain callbacks.
    ``_configure_hooks`` is a version-pinned core integration point: its
    ContextVars include the run collector and dynamically registered callbacks.
    Environment-created hook handlers cannot be suppressed by a ContextVar, so
    such a configuration is rejected before execution instead.
    """
    hooks = tuple(tracer_context._configure_hooks)
    environment_hooks = (name for _, _, handler, name in hooks if handler and name)
    if any(
        os.environ.get(name)
        for name in ("LANGCHAIN_TRACING", "LANGCHAIN_HANDLER", *environment_hooks)
    ):
        raise SemanticError(
            "graph_tracing_configuration",
            "当前进程的追踪回调配置无法与本地分析隔离，请移除旧版或外部回调配置后重启服务。",
            status=503,
        )

    variables = dict.fromkeys(
        (
            var_child_runnable_config,
            tracer_context.tracing_v2_callback_var,
            *(item[0] for item in hooks),
        )
    )
    tokens = []
    try:
        for variable in variables:
            tokens.append((variable, variable.set(None)))
        with tracing_context(enabled=False, parent=False):
            yield
    finally:
        for variable, token in reversed(tokens):
            variable.reset(token)

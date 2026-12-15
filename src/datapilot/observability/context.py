"""ContextVar propagation follows local trusted execution, including AnyIO threads."""

from contextvars import ContextVar

recorder_context = ContextVar("datapilot_recorder", default=None)
span_context = ContextVar("datapilot_span", default=None)


def current_recorder():
    from datapilot.observability.recorder import NOOP_RECORDER

    return recorder_context.get() or NOOP_RECORDER


def current_span():
    from datapilot.observability.recorder import NOOP_HANDLE

    return span_context.get() or NOOP_HANDLE

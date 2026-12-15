"""Local, payload-free and best-effort execution observation."""

from datapilot.observability.context import current_recorder, current_span
from datapilot.observability.models import trace_identifier
from datapilot.observability.recorder import Recorder, drop_counts, get_recorder


def close_recorders(engine):
    from datapilot.observability.store import close_recorders as close

    return close(engine)


__all__ = [
    "Recorder",
    "close_recorders",
    "current_recorder",
    "current_span",
    "drop_counts",
    "get_recorder",
    "trace_identifier",
]

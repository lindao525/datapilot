"""Server-created HTTP identifiers; never populated from request headers."""

from contextvars import ContextVar
from uuid import UUID

request_id_context = ContextVar("datapilot_request_id", default=None)


def current_request_id():
    return request_id_context.get()


def bind_request_task(request, result):
    """Bind only a server result's task ID; return the original business object."""
    try:
        value = result.get("query_id") if isinstance(result, dict) else None
        if isinstance(value, (str, UUID)):
            request.state.observability_query_id = str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        pass
    return result

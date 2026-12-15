"""Only verified business data is returned; transport exceptions never escape as messages."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class CallResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    client_call_id: str
    connection_id: str
    tool: str
    category: Literal[
        "success",
        "state",
        "validation",
        "registry",
        "identity",
        "tool",
        "protocol",
        "transport",
        "timeout",
        "contract",
        "journal",
        "cancelled",
    ]
    code: str
    server_call_id: str | None = None
    dispatched: bool = False
    uncertain: bool = False
    retryable: bool = False
    data: dict[str, Any] | None = None
    details: dict[str, Any] | None = None

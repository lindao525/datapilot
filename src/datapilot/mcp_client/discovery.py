"""Single modern discovery with an explicit budget for the pinned MCP 2.3.0 SDK.

The SDK's send_discover hard-codes 10s and does not use the session read timeout.
This local adapter uses the same dispatcher, envelope and headers; it neither
modifies SDK globals nor retries, changes era or starts a second connection.
"""

from importlib.metadata import version

from mcp.shared.inbound import MCP_METHOD_HEADER, MCP_PROTOCOL_VERSION_HEADER
from mcp_types import (
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    PROTOCOL_VERSION_META_KEY,
    DiscoverRequest,
    DiscoverResult,
    RequestParams,
)

PROTOCOL_VERSION = "2026-07-28"
DISCOVERY_TIMEOUT_SECONDS = 45


async def discover_once(session):
    if version("mcp") != "2.3.0":
        raise RuntimeError("MCP discovery adapter requires the verified SDK version")
    request = DiscoverRequest(
        params=RequestParams(
            _meta={
                PROTOCOL_VERSION_META_KEY: PROTOCOL_VERSION,
                CLIENT_INFO_META_KEY: session._client_info.model_dump(
                    by_alias=True, mode="json", exclude_none=True
                ),
                CLIENT_CAPABILITIES_META_KEY: session._build_capabilities(
                    PROTOCOL_VERSION
                ).model_dump(by_alias=True, mode="json", exclude_none=True),
            }
        )
    )
    data = request.model_dump(by_alias=True, mode="json", exclude_none=True)
    raw = await session._dispatcher.send_raw_request(
        data["method"],
        data.get("params"),
        {
            "timeout": DISCOVERY_TIMEOUT_SECONDS,
            "cancel_on_abandon": False,
            "headers": {
                MCP_PROTOCOL_VERSION_HEADER: PROTOCOL_VERSION,
                MCP_METHOD_HEADER: data["method"],
            },
        },
    )
    # Preserve the SDK's negative-cache-TTL normalization before typed validation.
    if isinstance(raw, dict):
        ttl = raw.get("ttlMs")
        if isinstance(ttl, int | float) and not isinstance(ttl, bool) and ttl < 0:
            raw = dict(raw) | {"ttlMs": 0}
    return DiscoverResult.model_validate(raw)

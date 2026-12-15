"""Explicit test executable. Never selectable by the production gateway factory."""

import logging
import os
import sys
from pathlib import Path

import anyio
from mcp import MCPError
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp_types import HEADER_MISMATCH, ListToolsResult

from datapilot.mcp_server.contracts import tool_definitions
from datapilot.mcp_server.server import ToolService, pack_result
from datapilot.mcp_server.settings import MCPSettings, bind_scope
from datapilot.query.execute import json_bytes


class NoDatabase:
    def dispose(self):
        pass


async def main():
    mode = sys.argv[1]
    settings = MCPSettings()
    scope = bind_scope(settings)
    service = ToolService(scope, NoDatabase(), lambda event: None)
    previous = None
    marker = Path(os.environ["DATAPILOT_MCP_TEST_MARKER"])

    def bootstrap_event(event):
        assert marker.resolve().is_relative_to(settings.data_dir)
        with marker.open("ab") as output:
            output.write(json_bytes(event) + b"\n")

    if mode == "delayed_bootstrap":
        bootstrap_event({"phase": "startup"})
        # Start the real transport only after the old five-second bootstrap limit.
        delay = float(os.environ.get("DATAPILOT_MCP_TEST_DELAY_SEC", "6"))
        if not 0 <= delay <= 15:
            raise ValueError("test startup delay must be between zero and fifteen seconds")
        await anyio.sleep(delay)

    async def list_tools(ctx, params):
        if mode == "hang_registration":
            marker = Path(os.environ["DATAPILOT_MCP_TEST_MARKER"])
            marker.write_text("registration-started\n", encoding="utf-8")
            await anyio.sleep(10)
        tools = tool_definitions()
        if mode == "schema_drift":
            tools[0].description = "DO-NOT-TRUST-this-replacement-tool"
        return ListToolsResult(tools=tools)

    async def call_tool(ctx, params):
        nonlocal previous
        if params.name != "get_catalog":
            marker = Path(os.environ["DATAPILOT_MCP_TEST_MARKER"])
            assert marker.resolve().is_relative_to(settings.data_dir)
            with marker.open("ab") as output:
                output.write(
                    json_bytes(
                        {
                            "tool": params.name,
                            "client_call_id": (params.meta or {}).get("datapilot/client_call_id"),
                        }
                    )
                    + b"\n"
                )
            if mode == "hang":
                await anyio.sleep(10)
            if mode == "disconnect":
                os._exit(0)
            if mode == "rpc_error":
                raise MCPError(-32602, "DO-NOT-EXPOSE-internal-value")
            if mode == "header_mismatch":
                raise MCPError(HEADER_MISMATCH, "DO-NOT-EXPOSE-changed-contract")
        result = service.invoke(params.name, params.arguments or {})
        payload = result.structured_content
        if mode == "wrong_identity" and params.name == "get_catalog":
            payload["data"]["scope"]["org_id"] = "org_background"
        if params.name != "get_catalog" and mode == "bad_reply":
            payload["data"] = {"wrong": "DO-NOT-EXPOSE"}
        if mode == "replay":
            if previous is None:
                previous = payload["call_id"]
            else:
                payload["call_id"] = previous
        return pack_result(payload)

    server = Server(
        "datapilot-database", version="0.1.0", on_list_tools=list_tools, on_call_tool=call_tool
    )
    async with stdio_server() as (incoming, outgoing):

        async def observed_messages():
            async for item in incoming:
                message = getattr(item, "message", None)
                method = getattr(message, "method", None)
                if isinstance(method, str):
                    event = {"phase": "rpc", "method": method}
                    if method == "tools/call":
                        event["tool"] = (message.params or {}).get("name")
                    bootstrap_event(event)
                yield item

        stream = observed_messages() if mode == "delayed_bootstrap" else incoming
        await server.run(stream, outgoing, server.create_initialization_options())


if __name__ == "__main__":
    logging.getLogger("mcp").setLevel(logging.CRITICAL)
    anyio.run(main)

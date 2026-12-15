"""Only MCP JSON-RPC messages may use stdout. Startup errors are deliberately generic."""

import logging
import sys

from datapilot.mcp_server.settings import MCPSettings, bind_scope


async def serve(server):
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (incoming, outgoing):
        await server.run(incoming, outgoing, server.create_initialization_options())


def main():
    audit = engine = query_cache = None
    # Malformed protocol messages and SDK diagnostics must not echo request values.
    logging.getLogger("mcp").setLevel(logging.CRITICAL)
    try:
        settings = MCPSettings()
        # Local compatibility credentials can be rejected before opening IO.
        scope = bind_scope(settings) if settings.auth_mode == "local_tokens" else None
        # Reject invalid credentials before importing the protocol, SQL engine
        # and audit stack, or opening any database/log resources.
        import anyio

        from datapilot.mcp_server.audit import AuditLog
        from datapilot.mcp_server.server import create_server
        from datapilot.persistence.local import engine_for
        from datapilot.storage import initialize_storage

        paths = initialize_storage(settings.data_dir)
        audit = AuditLog(paths["logs"])
        engine = engine_for(
            settings.database_url.get_secret_value(),
            pool_size=1,
            max_overflow=0,
            connect_timeout=3,
            connection_attempts=1,
            deployment_mode=settings.deployment_mode,
        )
        if settings.auth_mode == "database":
            scope = bind_scope(settings, engine)
        from datapilot.query_cache.service import create_query_cache

        query_cache = create_query_cache(settings, engine, scope)
        server = create_server(scope, engine, audit, query_cache=query_cache)
    except Exception:
        if query_cache is not None:
            query_cache.close()
        if engine is not None:
            engine.dispose()
        if audit is not None:
            audit.close()
        print(
            "DataPilot MCP startup failed: check private bootstrap configuration", file=sys.stderr
        )
        raise SystemExit(2) from None
    try:
        anyio.run(serve, server)
    except KeyboardInterrupt:
        pass
    except Exception:
        print("DataPilot MCP stopped: transport or service failure", file=sys.stderr)
        raise SystemExit(1) from None
    finally:
        if query_cache is not None:
            query_cache.close()
        engine.dispose()
        audit.close()


if __name__ == "__main__":
    main()

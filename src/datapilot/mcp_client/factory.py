"""Only this trusted factory selects executable, account, and scope; no model parameters."""

import sys
from pathlib import Path

from mcp.client.stdio import StdioServerParameters

from datapilot.mcp_client.client import ManagedMCPClient
from datapilot.mcp_client.journal import CallJournal
from datapilot.semantic.access import load_access


def create_gateway(settings, scope, platform_engine):
    if settings.analytics_database_url is None:
        raise ValueError("trusted identity is not available in platform configuration")
    auth_mode = getattr(settings, "auth_mode", "local_tokens")
    if auth_mode == "database":
        from datapilot.identity.models import IdentityError
        from datapilot.identity.store import IdentityStore
        from datapilot.semantic.errors import SemanticError

        try:
            credential = IdentityStore(platform_engine).delegate(scope)
        except IdentityError as exc:
            raise SemanticError(exc.code, exc.message, status=exc.status) from None
        access_env = {"DATAPILOT_MCP_DELEGATION": credential}
    else:
        records = load_access(settings.semantic_access_file)
        record = next((record for record in records if record.scope == scope), None)
        if record is None:
            raise ValueError("trusted identity is not available in platform configuration")
        access_env = {
            "DATAPILOT_MCP_ACCESS_FILE": str(settings.semantic_access_file),
            "DATAPILOT_MCP_ACCESS_TOKEN": record.token.get_secret_value(),
        }
    temp = settings.data_dir / "tmp"
    temp.mkdir(exist_ok=True)
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "datapilot.mcp_server"],
        # A wheel lives under site-packages; parents[3] is no longer a project root.
        cwd=Path.cwd(),
        env={
            "DATAPILOT_MCP_DATA_DIR": str(settings.data_dir),
            "DATAPILOT_MCP_DEPLOYMENT_MODE": getattr(settings, "deployment_mode", "host"),
            "DATAPILOT_MCP_DATABASE_URL": settings.analytics_database_url.get_secret_value(),
            "DATAPILOT_MCP_AUTH_MODE": auth_mode,
            "DATAPILOT_MCP_QUERY_CACHE_ENABLED": str(
                getattr(settings, "query_cache_enabled", False)
            ).lower(),
            "DATAPILOT_MCP_QUERY_CACHE_TTL_SECONDS": str(
                getattr(settings, "query_cache_ttl_seconds", 60)
            ),
            "DATAPILOT_MCP_RUNTIME_REDIS_PORT": str(getattr(settings, "runtime_redis_port", 56381)),
            "DATAPILOT_RUNTIME_ROLE": "cache",
            **access_env,
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TEMP": str(temp),
            "TMP": str(temp),
        },
    )
    return ManagedMCPClient(
        parameters, scope, CallJournal(platform_engine), settings.data_dir / "logs"
    )

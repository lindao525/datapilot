"""Fixed service endpoints, never user/model supplied host or privilege overrides."""

import os

from sqlalchemy.engine import make_url


def mode(value=None):
    value = os.environ.get("DATAPILOT_DEPLOYMENT_MODE", "host") if value is None else value
    if value not in {"host", "compose"}:
        raise ValueError("unsupported deployment mode")
    return value


def validate_compose_database(value):
    """The local private-network TLS exception applies to exactly this target."""
    url = make_url(value)
    if not (
        url.drivername == "postgresql+psycopg"
        and url.host == "postgres"
        and url.port == 5432
        and url.username in {"datapilot_app", "datapilot_reader"}
        and bool(url.password)
        and url.database == "datapilot"
        and not url.query
    ):
        raise ValueError("Compose database must use its fixed least-privilege service target")
    return url


def redis_endpoint(settings, *, runtime=False):
    deployment_mode = mode(getattr(settings, "deployment_mode", "host"))
    port = getattr(settings, "runtime_redis_port", 56381) if runtime else settings.redis_port
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("invalid Redis port")
    if deployment_mode == "compose":
        if port != 6379:
            raise ValueError("Compose Redis requires the fixed internal port")
        return ("redis-runtime" if runtime else "redis"), 6379
    return "127.0.0.1", port

"""Current identity/source fences wrap both hits and newly computed cache entries."""

import sqlalchemy as sa

from datapilot.mcp_client.registry import ToolRegistry
from datapilot.query.policy import POLICY_VERSION
from datapilot.query_cache.models import CACHE_VERSION, SourceFence
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError


def read_source_fence(engine, scope):
    with engine.connect().execution_options(isolation_level="READ COMMITTED") as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout='3s'")
        value = connection.scalar(
            sa.text("SELECT platform.query_cache_source_fence(:token)"),
            {"token": engine._datapilot_delegation},
        )
    try:
        source = SourceFence.model_validate(value)
        if source.scope_sha256 != digest(scope):
            raise ValueError
    except (TypeError, ValueError):
        raise SemanticError(
            "query_cache_source_unavailable", "查询缓存的当前授权数据来源无法核验", status=503
        ) from None
    return source


class QueryCache:
    def __init__(self, store, source_reader, *, profile="postgresql-reader-semantics-v1"):
        self.store, self.source_reader, self.profile = store, source_reader, profile

    def execute(self, plan, scope, catalog, compute):
        before = self.source_reader()
        if before.scope_sha256 != digest(scope):
            raise SemanticError("access_revoked", "工具权限范围已改变", status=403)
        binding = {
            "version": CACHE_VERSION,
            "configuration_profile": self.profile,
            "principal_id": scope.principal_id,
            "org_id": scope.org_id,
            "scope_sha256": digest(scope),
            "scope": scope.model_dump(mode="json"),
            "request": plan.request.model_dump(mode="json"),
            "plan_id": plan.plan_id,
            "catalog_sha256": plan.catalog_sha256,
            "policy_version": POLICY_VERSION,
            "executor_version": "compiled-semantics-v1",
            "max_groups": 50,
            "source": before.model_dump(mode="json"),
        }
        result, outcome, age = self.store.get(binding)
        registry = ToolRegistry()
        if result is not None:
            try:
                registry.check_identity(
                    "query_metrics", {"request": binding["request"]}, result, scope
                )
            except Exception:
                result, outcome, age = None, "miss_invalid_result", None
        if result is None:
            result = compute()
            registry.check_identity("query_metrics", {"request": binding["request"]}, result, scope)
        after = self.source_reader()
        if before != after:
            raise SemanticError(
                "task_data_changed", "查询期间授权范围或数据来源改变，已停止", status=409
            )
        evidence = {"cache_outcome": outcome, "cached_source_epoch": before.data_epoch}
        if outcome == "hit":
            evidence["cache_age_ms"] = age
        else:
            evidence["cache_fill_outcome"] = self.store.put(binding, result)
        return result, evidence

    def close(self):
        self.store.close()


def create_query_cache(settings, engine, scope):
    if not settings.query_cache_enabled or settings.auth_mode != "database":
        return None
    from datapilot.query_cache.store import EncryptedQueryStore
    from datapilot.runtime_resources import load_cache_key, new_client

    key = load_cache_key(settings)
    client = new_client(settings, role="cache")
    try:
        store = EncryptedQueryStore(client, key, ttl_seconds=settings.query_cache_ttl_seconds)
    except Exception:
        client.close()
        raise
    return QueryCache(store, lambda: read_source_fence(engine, scope))

"""Self-contained cache safety proofs: no DB, Redis, processes or model services."""

from copy import deepcopy
from time import time

import pytest
from cryptography.fernet import Fernet

from datapilot.mcp_server.server import ToolService
from datapilot.query_cache.models import MAX_CACHE_ENTRIES, MAX_RESULT_BYTES, SourceFence
from datapilot.query_cache.service import QueryCache
from datapilot.query_cache.store import EncryptedQueryStore
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query


class MemoryRedis:
    def __init__(self):
        self.values, self.expirations = {}, []
        self.fail_get = self.fail_set = False

    def get(self, key):
        if self.fail_get:
            raise ConnectionError("private transport detail")
        return self.values.get(key)

    def set(self, key, value, *, ex):
        if self.fail_set:
            raise ConnectionError("private transport detail")
        self.values[key] = value
        self.expirations.append(ex)
        return True

    def close(self):
        pass


@pytest.fixture
def scenario():
    catalog = load_catalog()
    scope = TrustedScope(
        principal_id="cache-proof",
        org_id="org_reference",
        label="模拟参考组织",
        metric_ids=frozenset(m.id for m in catalog.metrics),
        dimension_ids=frozenset(d.id for d in catalog.dimensions),
    )
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        }
    )
    plan = plan_query(request, scope, catalog)
    result = {
        "plan_id": plan.plan_id,
        "catalog_version": catalog.version,
        "catalog_sha256": plan.catalog_sha256,
        "scope": {"principal_id": scope.principal_id, "org_id": scope.org_id, "label": scope.label},
        "selection": plan.request.model_dump(mode="json"),
        "totals": {"net_sales": {"value": 12345, "unit": "CNY_cent", "unavailable_reason": None}},
        "rows": [],
        "row_count": 0,
        "truncated": False,
        "warnings": list(plan.warnings),
        "execution_source": "postgresql_compiled_semantics",
    }
    source = SourceFence(
        data_epoch=4,
        dataset_id="synthetic-reference",
        manifest_sha256="a" * 64,
        imported_at="2026-10-01T00:00:00+00:00",
        database_name="datapilot_test",
        database_oid=16384,
        postmaster_started_at="2026-10-29T01:02:03+00:00",
        scope_sha256=digest(scope),
    )
    client = MemoryRedis()
    now = [time()]
    store = EncryptedQueryStore(client, Fernet.generate_key(), clock=lambda: now[0])
    cache = QueryCache(store, lambda: source)
    return scope, catalog, plan, result, source, client, now, store, cache


def test_hit_preserves_canonical_result_and_never_slides_expiry(scenario):
    scope, catalog, plan, expected, _, client, now, _, cache = scenario
    calls = []

    def compute():
        calls.append(1)
        return deepcopy(expected)

    first, evidence = cache.execute(plan, scope, catalog, compute)
    assert evidence["cache_outcome"] == "miss_absent"
    assert evidence["cache_fill_outcome"] == "filled"
    now[0] += 1
    second, evidence = cache.execute(plan, scope, catalog, compute)
    assert first == second == expected and calls == [1]
    assert evidence["cache_outcome"] == "hit" and evidence["cache_age_ms"] == 1000
    assert client.expirations == [60]
    assert b"12345" not in next(iter(client.values.values()))


def test_absolute_expiry_recomputes_even_if_redis_retains_key(scenario):
    scope, catalog, plan, result, _, _, now, _, cache = scenario
    cache.execute(plan, scope, catalog, lambda: result)
    now[0] += 61
    calls = []
    _, evidence = cache.execute(plan, scope, catalog, lambda: calls.append(1) or result)
    assert calls == [1] and evidence["cache_outcome"] == "miss_invalid"


@pytest.mark.parametrize("fault", ["fail_get", "fail_set"])
def test_redis_fault_falls_back_without_stale_or_leaked_details(scenario, fault):
    scope, catalog, plan, result, _, client, _, _, cache = scenario
    setattr(client, fault, True)
    actual, evidence = cache.execute(plan, scope, catalog, lambda: result)
    assert actual == result
    assert "unavailable" in str(evidence)
    assert "private" not in str(evidence)


@pytest.mark.parametrize("mutation", ["ciphertext", "copied_binding", "invalid_result"])
def test_tampering_and_copying_cached_ciphertext_cannot_return_values(scenario, mutation):
    scope, catalog, plan, result, _, client, _, store, cache = scenario
    cache.execute(plan, scope, catalog, lambda: result)
    key = next(iter(client.values))
    if mutation == "ciphertext":
        client.values[key] = b"corrupt"
    else:
        from datapilot.recovery.crypto import _decode, _encode

        value = _decode(store.cipher.decrypt(client.values[key]))
        if mutation == "copied_binding":
            value["binding"]["principal_id"] = "another-user"
        else:
            value["result"]["execution_source"] = "fabricated"
        client.values[key] = store.cipher.encrypt(_encode(value))
    calls = []
    actual, evidence = cache.execute(plan, scope, catalog, lambda: calls.append(1) or result)
    assert calls == [1] and actual == result
    assert evidence["cache_outcome"] in {"miss_invalid", "miss_invalid_result"}


@pytest.mark.parametrize(
    "field,value",
    [
        ("data_epoch", 5),
        ("manifest_sha256", "b" * 64),
        ("postmaster_started_at", "2026-10-29T02:02:03+00:00"),
    ],
)
def test_fresh_source_generation_changes_invalidate_previous_value(scenario, field, value):
    scope, catalog, plan, result, source, _, _, _, cache = scenario
    cache.execute(plan, scope, catalog, lambda: result)
    cache.source_reader = lambda: source.model_copy(update={field: value})
    calls = []
    _, evidence = cache.execute(plan, scope, catalog, lambda: calls.append(1) or result)
    assert calls == [1] and evidence["cache_outcome"] != "hit"


@pytest.mark.parametrize("hit", [True, False])
def test_data_changes_during_hit_or_compute_never_publish(scenario, hit):
    scope, catalog, plan, result, source, _, _, _, cache = scenario
    if hit:
        cache.execute(plan, scope, catalog, lambda: result)
    sources = iter([source, source.model_copy(update={"data_epoch": 5})])
    cache.source_reader = lambda: next(sources)
    with pytest.raises(SemanticError) as error:
        cache.execute(plan, scope, catalog, lambda: result)
    assert error.value.code == "task_data_changed"


def test_scope_isolation_includes_full_permissions(scenario):
    scope, catalog, _, result, source, _, _, _, cache = scenario
    request = QueryRequest.model_validate(result["selection"])
    cache.execute(plan_query(request, scope, catalog), scope, catalog, lambda: result)
    reduced = scope.model_copy(update={"metric_ids": frozenset({"net_sales"})})
    new_plan = plan_query(request, reduced, catalog)
    cache.source_reader = lambda: source.model_copy(update={"scope_sha256": digest(reduced)})
    new_result = result | {"plan_id": new_plan.plan_id}
    calls = []
    _, evidence = cache.execute(new_plan, reduced, catalog, lambda: calls.append(1) or new_result)
    assert calls == [1] and evidence["cache_outcome"] != "hit"


def test_revoked_delegation_rejects_hit_before_return(scenario, monkeypatch):
    scope, catalog, plan, result, _, _, _, _, cache = scenario
    cache.execute(plan, scope, catalog, lambda: result)

    class Engine:
        _datapilot_auth_mode = "database"
        _datapilot_delegation = "opaque-test-delegation"

    def revoked(*args):
        raise SemanticError("access_revoked", "工具身份委派已失效", status=403)

    monkeypatch.setattr("datapilot.mcp_server.server.resolve_delegation", revoked)
    service = ToolService(scope, Engine(), lambda event: None, query_cache=cache)
    reply = service.invoke("query_metrics", {"request": plan.request.model_dump(mode="json")})
    assert reply.is_error and reply.structured_content["error"]["code"] == "access_revoked"


def test_each_hit_has_fresh_mcp_ids_and_local_audit_only(scenario, monkeypatch):
    scope, _, plan, expected, _, _, _, _, cache = scenario

    class Engine:
        _datapilot_auth_mode = "database"
        _datapilot_delegation = "opaque-test-delegation"

    authorizations, computations, events = [], [], []
    monkeypatch.setattr(
        "datapilot.mcp_server.server.resolve_delegation",
        lambda *args: authorizations.append(1) or (scope, "analyst"),
    )
    monkeypatch.setattr(
        "datapilot.mcp_server.server.execute_plan", lambda *args: computations.append(1) or expected
    )
    service = ToolService(scope, Engine(), events.append, query_cache=cache)
    args = {"request": plan.request.model_dump(mode="json")}
    first, second = service.invoke("query_metrics", args), service.invoke("query_metrics", args)
    assert first.structured_content["data"] == second.structured_content["data"] == expected
    assert first.structured_content["call_id"] != second.structured_content["call_id"]
    assert authorizations == [1] * 4 and computations == [1]
    assert events[-1]["cache_outcome"] == "hit"
    assert not any(key.startswith("cache") for key in second.structured_content["data"])


def test_revocation_after_hit_suppresses_business_payload(scenario, monkeypatch):
    scope, _, plan, expected, _, _, _, _, cache = scenario
    cache.execute(plan, scope, load_catalog(), lambda: expected)

    class Engine:
        _datapilot_auth_mode = "database"
        _datapilot_delegation = "opaque-test-delegation"

    attempts = []

    def authorize(*args):
        attempts.append(1)
        if len(attempts) == 2:
            raise SemanticError("access_revoked", "工具身份委派已失效", status=403)
        return scope, "analyst"

    monkeypatch.setattr("datapilot.mcp_server.server.resolve_delegation", authorize)
    events = []
    service = ToolService(scope, Engine(), events.append, query_cache=cache)
    reply = service.invoke("query_metrics", {"request": plan.request.model_dump(mode="json")})
    assert reply.is_error and reply.structured_content["data"] is None
    assert reply.structured_content["error"]["code"] == "access_revoked"
    assert events[-1]["cache_outcome"] == "hit"


def test_local_token_mode_cannot_use_injected_cache(scenario, monkeypatch):
    scope, _, plan, result, _, _, _, _, _ = scenario

    class ForbiddenCache:
        def execute(self, *args):
            raise AssertionError("local token mode must not read shared query cache")

    monkeypatch.setattr("datapilot.mcp_server.server.execute_plan", lambda *args: result)
    service = ToolService(scope, object(), lambda event: None, query_cache=ForbiddenCache())
    reply = service.invoke("query_metrics", {"request": plan.request.model_dump(mode="json")})
    assert not reply.is_error and reply.structured_content["data"] == result


def test_storage_has_fixed_capacity_and_rejects_large_results(scenario):
    *_, store, _ = scenario
    for index in range(MAX_CACHE_ENTRIES * 3):
        binding = {"source": {"database_name": "datapilot_test"}, "request": index}
        assert store.put(binding, {"value": index}) == "filled"
    assert len(store.client.values) <= MAX_CACHE_ENTRIES
    assert store.put(binding, {"value": "x" * MAX_RESULT_BYTES}) == "fill_too_large"


@pytest.mark.parametrize("ttl", [0, 61, True])
def test_ttl_is_bounded(ttl):
    with pytest.raises(ValueError):
        EncryptedQueryStore(MemoryRedis(), Fernet.generate_key(), ttl_seconds=ttl)


def test_source_fence_allows_exact_isolated_performance_database(scenario):
    source = scenario[4]
    actual = SourceFence.model_validate(
        source.model_dump() | {"database_name": "datapilot_perf22"}
    )
    assert actual.database_name == "datapilot_perf22"


def test_source_fence_rejects_arbitrary_database_name(scenario):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        SourceFence.model_validate(scenario[4].model_dump() | {"database_name": "other_database"})

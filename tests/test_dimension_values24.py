"""Authoritative dimension identities, scoped publication and pre-SQL rejection."""

import hashlib
import json

import pytest
from sqlalchemy.dialects import postgresql

from datapilot.analysis.plans import TaskStep, authorize_steps
from datapilot.datasets.bundle import table_bytes
from datapilot.datasets.generate import generate_dataset
from datapilot.mcp_server.server import ToolService
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog, public_catalog
from datapilot.semantic.dimension_values import (
    REGISTRY_SHA256,
    REGISTRY_VERSION,
    DimensionValueRegistry,
    _read_registry,
    _resolve_value,
    load_dimension_registry,
    public_dimension_values,
)
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import compile_query
from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


@pytest.fixture(scope="module")
def scope(catalog):
    return TrustedScope(
        principal_id="domain-reference",
        label="模拟参考范围",
        org_id="org_reference",
        metric_ids=frozenset(m.id for m in catalog.metrics),
        dimension_ids=frozenset(d.id for d in catalog.dimensions),
    )


def request(dimension="region", values=("east",), *, month="09"):
    start, end = ("2026-08-01", "2026-09-01") if month == "08" else ("2026-09-01", "2026-10-01")
    return QueryRequest.model_validate(
        {
            "catalog_version": "retail-metrics-1.0.0",
            "metrics": [
                "paid_amount",
                "refund_amount",
                "net_sales",
                "paid_order_count",
                "paid_aov",
            ],
            "period": {"kind": "calendar_month", "start": start, "end": end},
            "group_by": ["category"],
            "filters": [{"dimension": dimension, "values": values}],
        }
    )


def test_registry_provenance_matches_independent_fixed_source_tables():
    registry = load_dimension_registry()
    dataset = generate_dataset(registry.source_seed, registry.source_background_orders)
    assert registry.version == REGISTRY_VERSION
    assert dataset.tables["organizations"][0].org_id in {"org_reference", "org_background"}
    for table, pin in registry.source_tables.items():
        content = table_bytes(dataset.tables[table])
        assert len(content) == pin.bytes
        assert len(dataset.tables[table]) == pin.rows
        assert hashlib.sha256(content).hexdigest() == pin.sha256
    for domain in registry.dimensions:
        actual = {
            (getattr(row, domain.source_id_column), getattr(row, domain.source_label_column))
            for row in dataset.tables[domain.source_table]
        }
        assert actual == {(value.id, value.label) for value in domain.values}
    # Historical 数码 exists even though products.current_category changed to 家居.
    assert "数码" in {v.id for d in registry.dimensions if d.id == "category" for v in d.values}
    assert "数码" not in {p.current_category for p in dataset.tables["products"]}


def test_registry_resource_drift_fails_closed(tmp_path):
    from datapilot.semantic.dimension_values import RESOURCE

    original = RESOURCE.read_bytes()
    assert hashlib.sha256(original).hexdigest() == REGISTRY_SHA256
    target = tmp_path / "registry.json"
    target.write_bytes(original.replace("华东".encode(), "华南".encode()))
    with pytest.raises(RuntimeError, match="integrity"):
        _read_registry(target)


@pytest.mark.parametrize(
    "dimension,label,canonical",
    [
        ("region", "华东", "east"),
        ("region", "华北", "north"),
        ("region", "西部", "west"),
        ("channel", "线上商城", "online"),
        ("channel", "门店", "store"),
        ("channel", "平台店铺", "mall"),
        ("category", "数码", "数码"),
    ],
)
def test_exact_business_labels_have_canonical_plans(catalog, scope, dimension, label, canonical):
    named = plan_query(request(dimension, (label,)), scope, catalog)
    identified = plan_query(request(dimension, (canonical,)), scope, catalog)
    assert named == identified
    assert named.request.filters[0].values == (canonical,)
    assert (
        named.catalog_sha256 == "0606ad0088ab4e2cf38f4e2d8bd7195d9f322b96b7c8982d23151baebfafc632"
    )
    assert named.plan_id == digest(
        {
            "request": identified.request.model_dump(mode="json"),
            "catalog": PUBLISHED_SHA256[catalog.version],
            "scope": digest(scope),
        }
    )


def test_label_duplicates_collapse_before_query_deduplication(catalog, scope):
    selected = plan_query(request(values=("east", "华东", "east")), scope, catalog)
    assert selected.request.filters[0].values == ("east",)
    steps = tuple(
        TaskStep(step_id=f"s{i}", tool="query_metrics", depends_on=(), request=request(values=(v,)))
        for i, v in enumerate(("east", "华东"), 1)
    )
    with pytest.raises(SemanticError) as error:
        authorize_steps((), steps, scope, catalog, 6)
    assert error.value.code == "plan_duplicate_query"


@pytest.mark.parametrize("value", ["华南", "private-east", "EAST", "华东 ", "east') OR true --"])
def test_unknown_or_guessed_values_rejected_in_all_mcp_query_entries(catalog, scope, value):
    service = ToolService(scope, object(), None)
    for tool in ("plan_metrics", "query_metrics"):
        with pytest.raises(SemanticError) as error:
            service.perform(tool, {"request": request(values=(value,)).model_dump(mode="json")})
        assert error.value.code == "invalid_filter_value"
        assert value not in json.dumps(error.value.public(), ensure_ascii=False)


def test_ambiguous_exact_label_cannot_choose_an_identity():
    raw = load_dimension_registry().model_dump(mode="json")
    region = next(d for d in raw["dimensions"] if d["id"] == "region")
    region["values"][1]["label"] = "华东"
    ambiguous = DimensionValueRegistry.model_validate(raw)
    with pytest.raises(SemanticError) as error:
        _resolve_value(ambiguous, "region", "华东")
    assert error.value.code == "ambiguous_filter_value"
    assert _resolve_value(ambiguous, "region", "east") == "east"


def test_scope_is_canonical_and_labels_cannot_broaden_permissions(catalog, scope):
    east = scope.model_copy(
        update={"mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),)}
    )
    assert plan_query(request(values=("华东",)), east, catalog).request.filters[0].values == (
        "east",
    )
    with pytest.raises(SemanticError) as error:
        plan_query(request(values=("华北",)), east, catalog)
    assert error.value.code == "scope_conflict"
    invalid = east.model_copy(
        update={"mandatory_filters": (DimensionFilter(dimension="region", values=("华东",)),)}
    )
    with pytest.raises(RuntimeError, match="invalid canonical"):
        plan_query(request(), invalid, catalog)


def test_metadata_only_publishes_authorized_dimension_and_mandatory_values(catalog, scope):
    east = scope.model_copy(
        update={"mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),)}
    )
    metadata = public_catalog(catalog, east)["dimension_values"]
    region = next(d for d in metadata["dimensions"] if d["id"] == "region")
    assert region["values"] == [{"id": "east", "label": "华东"}]
    assert metadata["registry_version"] == REGISTRY_VERSION
    assert metadata["registry_sha256"] == REGISTRY_SHA256
    hidden = east.model_copy(update={"dimension_ids": frozenset({"channel"})})
    visible = public_dimension_values(hidden, catalog)
    assert [d["id"] for d in visible["dimensions"]] == ["channel"]
    assert all(
        term not in json.dumps(visible, ensure_ascii=False) for term in ("east", "华东", "region")
    )
    assert (
        ToolService(east, object(), None).perform(
            "get_catalog", {"catalog_version": catalog.version}
        )["dimension_values"]
        == metadata
    )


def test_repeated_mandatory_clauses_intersect_in_metadata_and_plan(catalog, scope):
    restricted = scope.model_copy(
        update={
            "mandatory_filters": (
                DimensionFilter(dimension="region", values=("east", "north")),
                DimensionFilter(dimension="region", values=("east",)),
            )
        }
    )
    domain = next(
        d for d in public_dimension_values(restricted, catalog)["dimensions"] if d["id"] == "region"
    )
    assert domain["values"] == [{"id": "east", "label": "华东"}]
    with pytest.raises(SemanticError) as error:
        plan_query(request(values=("华北",)), restricted, catalog)
    assert error.value.code == "scope_conflict"


def test_compiled_parameters_use_ids_and_legal_empty_period_needs_no_fact_lookup(catalog, scope):
    named = plan_query(request(values=("华东",)), scope, catalog)
    query, params = compile_query(
        named, scope, catalog, named.request.period, grouped=True, max_groups=50
    )
    sql = str(query.compile(dialect=postgresql.dialect()))
    assert "华东" not in sql
    assert params["filter_0"] == ["east"]
    assert params["scope_org_id"] == "org_reference"
    empty = plan_query(request("channel", ("平台店铺",), month="08"), scope, catalog)
    assert empty.request.filters[0].values == ("mall",)

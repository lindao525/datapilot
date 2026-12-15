"""Published, digest-pinned semantic definitions; descriptions are never evaluated as SQL."""

import hashlib
import json
import unicodedata
from functools import lru_cache
from pathlib import Path

from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Catalog, TrustedScope

CURRENT_VERSION = "retail-metrics-1.0.0"
# Filled with the reviewed resource digest before publication and verification.
PUBLISHED_SHA256 = {
    CURRENT_VERSION: "0606ad0088ab4e2cf38f4e2d8bd7195d9f322b96b7c8982d23151baebfafc632"
}


def digest(value) -> str:
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@lru_cache(maxsize=4)
def load_catalog(version: str = CURRENT_VERSION) -> Catalog:
    if version not in PUBLISHED_SHA256:
        raise SemanticError("catalog_version_unavailable", "请求的指标目录版本不可用", status=409)
    raw = Path(__file__).with_name("catalogs").joinpath(version + ".json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PUBLISHED_SHA256[version]:
        raise RuntimeError("Published semantic catalog integrity check failed")
    catalog = Catalog.model_validate_json(raw)
    dimensions = {item.id for item in catalog.dimensions}
    ids = {item.id for item in catalog.metrics}
    if (
        catalog.version != version
        or len(ids) != len(catalog.metrics)
        or len(dimensions) != len(catalog.dimensions)
        or any(set(item.dimensions) - dimensions for item in catalog.metrics)
        or {item.name for item in catalog.dataset.column_types} != set(catalog.dataset.columns)
        or len(catalog.dataset.column_types) != len(catalog.dataset.columns)
    ):
        raise RuntimeError("Invalid published catalog relationships")
    return catalog


def validate_scope(scope: TrustedScope, catalog: Catalog):
    from datapilot.semantic.dimension_values import validate_scope_values

    if (
        scope.metric_ids - {metric.id for metric in catalog.metrics}
        or scope.dimension_ids - {item.id for item in catalog.dimensions}
        or any(
            item.dimension not in {d.id for d in catalog.dimensions}
            for item in scope.mandatory_filters
        )
    ):
        raise RuntimeError("Access policy refers to unavailable semantic definitions")
    validate_scope_values(scope, catalog)


def normalize_term(term):
    return unicodedata.normalize("NFKC", term).strip().casefold()


def resolve_metric(term: str, scope: TrustedScope, catalog: Catalog):
    term = normalize_term(term)
    available = [metric for metric in catalog.metrics if metric.id in scope.metric_ids]
    exact = [metric for metric in available if metric.id == term]
    global_matches = [
        metric
        for metric in catalog.metrics
        if term in {normalize_term(name) for name in (metric.title, *metric.aliases)}
    ]
    matches = exact or [metric for metric in global_matches if metric.id in scope.metric_ids]
    if not matches:
        raise SemanticError("metric_not_available", "指标不存在或不在当前授权范围", status=404)
    if not exact and len(global_matches) > 1:
        raise SemanticError(
            "ambiguous_metric",
            "该名称对应多个业务口径，需要先澄清",
            status=409,
            details={
                "candidates": [{"id": metric.id, "title": metric.title} for metric in matches]
            },
        )
    return matches[0]


def public_metric(metric, scope):
    value = metric.model_dump(mode="json")
    value["dimensions"] = [name for name in metric.dimensions if name in scope.dimension_ids]
    return value


def public_catalog(catalog, scope):
    from datapilot.semantic.dimension_values import public_dimension_values

    validate_scope(scope, catalog)
    visible_dimensions = [item for item in catalog.dimensions if item.id in scope.dimension_ids]
    columns = {"order_id", "occurred_at", "kind", "amount_cents"} | {
        item.column for item in visible_dimensions
    }
    dataset = catalog.dataset.model_dump(mode="json")
    dataset["columns"] = [name for name in dataset["columns"] if name in columns]
    dataset["column_types"] = [item for item in dataset["column_types"] if item["name"] in columns]
    # Physical join paths are internal compiler metadata, not delegated to clients.
    dataset.pop("relation_paths")
    return {
        "version": catalog.version,
        "sha256": PUBLISHED_SHA256[catalog.version],
        "business_timezone": catalog.business_timezone,
        "currency": catalog.currency,
        "scope": {"principal_id": scope.principal_id, "label": scope.label, "org_id": scope.org_id},
        "dataset": dataset,
        "dimensions": [item.model_dump() for item in visible_dimensions],
        "dimension_values": public_dimension_values(scope, catalog),
        "metrics": [
            public_metric(metric, scope)
            for metric in catalog.metrics
            if metric.id in scope.metric_ids
        ],
    }

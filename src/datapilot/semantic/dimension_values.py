"""Digest-pinned business value identities, independent of model output and SQL."""

import hashlib
from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator

from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Contract

REGISTRY_VERSION = "retail-dimension-values-1.0.0"
REGISTRY_SHA256 = "4c9bc008074df495ec737bd3675e84654d7d87057e2cccce7d69d03a55b7edc0"
RESOURCE = Path(__file__).with_name("dimension_values") / (REGISTRY_VERSION + ".json")


class ValueIdentity(Contract):
    id: str = Field(min_length=1, max_length=100)
    label: str = Field(min_length=1, max_length=100)


class ValueDomain(Contract):
    id: str
    source_table: str
    source_id_column: str
    source_label_column: str
    values: tuple[ValueIdentity, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def distinct_ids(self):
        if len({value.id for value in self.values}) != len(self.values):
            raise ValueError("duplicate canonical dimension value")
        return self


class SourceTable(Contract):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    rows: int = Field(ge=1)
    bytes: int = Field(ge=1)


class DimensionValueRegistry(Contract):
    version: str
    catalog_version: str
    catalog_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_dataset_id: str
    source_seed: int
    source_background_orders: int
    source_tables: dict[str, SourceTable]
    source_policy: str
    dimensions: tuple[ValueDomain, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def distinct_domains(self):
        if len({domain.id for domain in self.dimensions}) != len(self.dimensions):
            raise ValueError("duplicate dimension value domain")
        if any(domain.source_table not in self.source_tables for domain in self.dimensions):
            raise ValueError("dimension value source table absent")
        return self


@lru_cache(maxsize=1)
def load_dimension_registry() -> DimensionValueRegistry:
    return _read_registry(RESOURCE)


def _read_registry(path: Path) -> DimensionValueRegistry:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REGISTRY_SHA256:
        raise RuntimeError("Published dimension value registry integrity check failed")
    registry = DimensionValueRegistry.model_validate_json(raw)
    if registry.version != REGISTRY_VERSION:
        raise RuntimeError("Published dimension value registry version mismatch")
    return registry


def _for_catalog(catalog):
    # Import locally to keep loading independent of model, database and catalog cycles.
    from datapilot.semantic.catalog import PUBLISHED_SHA256

    registry = load_dimension_registry()
    if (
        catalog.version != registry.catalog_version
        or PUBLISHED_SHA256.get(catalog.version) != registry.catalog_sha256
        or {d.id for d in registry.dimensions} != {d.id for d in catalog.dimensions}
    ):
        raise RuntimeError("Dimension value registry does not match the published catalog")
    return registry


def _resolve_value(registry, dimension, value, *, canonical_only=False):
    domain = next((d for d in registry.dimensions if d.id == dimension), None)
    if domain is None:
        raise SemanticError("filter_not_available", "筛选维度不可用", status=403)
    if value in {entry.id for entry in domain.values}:
        return value
    matches = (
        [] if canonical_only else [entry.id for entry in domain.values if entry.label == value]
    )
    if len(matches) == 1:
        return matches[0]
    code = "ambiguous_filter_value" if len(matches) > 1 else "invalid_filter_value"
    raise SemanticError(
        code,
        "筛选值不存在或无法唯一对应业务标识，请明确选择有效值",
        status=422,
        details={"dimension": dimension},
    )


def normalize_filter_values(dimension, values, catalog) -> tuple[str, ...]:
    """Only exact trusted IDs or exact unique labels; no guessed aliases/fuzzy match."""
    registry = _for_catalog(catalog)
    return tuple(sorted({_resolve_value(registry, dimension, value) for value in values}))


def validate_scope_values(scope, catalog):
    """Trusted authorization stays canonical; human labels cannot rewrite permissions."""
    registry = _for_catalog(catalog)
    for item in scope.mandatory_filters:
        try:
            for value in item.values:
                _resolve_value(registry, item.dimension, value, canonical_only=True)
        except SemanticError:
            raise RuntimeError(
                "Access policy contains an invalid canonical dimension value"
            ) from None


def mandatory_value_sets(scope):
    """Multiple mandatory constraints intersect; never let a later clause broaden one."""
    result = {}
    for item in scope.mandatory_filters:
        values = set(item.values)
        result[item.dimension] = (
            result[item.dimension] & values if item.dimension in result else values
        )
    return result


def public_dimension_values(scope, catalog) -> dict:
    registry = _for_catalog(catalog)
    validate_scope_values(scope, catalog)
    mandatory = mandatory_value_sets(scope)
    return {
        "registry_version": registry.version,
        "registry_sha256": REGISTRY_SHA256,
        "input_policy": "exact_id_or_unique_label",
        "dimensions": [
            {
                "id": domain.id,
                "values": [
                    value.model_dump(mode="json")
                    for value in domain.values
                    if domain.id not in mandatory or value.id in mandatory[domain.id]
                ],
            }
            for domain in registry.dimensions
            if domain.id in scope.dimension_ids
        ],
    }

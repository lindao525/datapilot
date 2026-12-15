"""Load reviewed fixtures and verify fixed dataset facts independently of runtime metadata."""

from collections import Counter
from pathlib import Path

from datapilot.datasets.bundle import table_bytes
from datapilot.datasets.models import TABLE_MODELS
from datapilot.evaluation.models import EvaluationSuite
from datapilot.semantic.catalog import digest
from datapilot.semantic.models import DimensionFilter, QueryRequest

DEFAULT_SUITE = Path(__file__).resolve().parents[3] / "evals" / "retail-v1.json"
DATA_SIGNATURE = "1fc438952cd1899f3d9f3973e696a1ddc95fba2c04cb91e2705f76fb928c889d"
PUBLISHED_SUITE_SHA256 = "8699ca293d44d9036bf563a40fa0e1e960b36d8035abfcfff6b9c58cdd52d645"


def suite_sha256(suite: EvaluationSuite) -> str:
    return digest(suite)


def data_signature(manifest) -> str:
    raw = manifest.model_dump(mode="json") if hasattr(manifest, "model_dump") else manifest
    keys = (
        "dataset_id",
        "schema_version",
        "generator_version",
        "seed",
        "background_orders",
        "business_timezone",
        "currency",
        "simulated_data",
    )
    return digest(
        {key: raw[key] for key in keys}
        | {
            "tables": {
                name: record for name, record in raw["files"].items() if name.endswith(".jsonl")
            }
        }
    )


def load_suite(path: Path | None = None) -> EvaluationSuite:
    packaged = Path(__file__).with_name("retail-v1.json")
    suite = EvaluationSuite.model_validate_json(
        (path or (packaged if packaged.is_file() else DEFAULT_SUITE)).read_bytes()
    )
    if (
        suite.reference_date.isoformat() != "2026-10-29"
        or suite.dataset.dataset_id != "retail-v1-s20261023-n1000"
        or suite.dataset.seed != 20261023
        or suite.dataset.background_orders != 1000
        or suite.dataset.signature != DATA_SIGNATURE
        or set(suite.dataset.table_files) != {name + ".jsonl" for name in TABLE_MODELS}
    ):
        raise ValueError("suite fixed dataset/date pin mismatch")
    pin_payload = {
        "dataset_id": suite.dataset.dataset_id,
        "schema_version": "retail-v1",
        "generator_version": "1",
        "seed": suite.dataset.seed,
        "background_orders": suite.dataset.background_orders,
        "business_timezone": "Asia/Shanghai",
        "currency": "CNY",
        "simulated_data": True,
        "tables": suite.dataset.table_files,
    }
    if digest(pin_payload) != DATA_SIGNATURE:
        raise ValueError("suite table hashes do not match published data signature")
    if suite_sha256(suite) != PUBLISHED_SUITE_SHA256:
        raise ValueError("suite content differs from the published version")
    return suite


def verify_dataset(suite, dataset):
    import hashlib

    actual = {}
    for name in TABLE_MODELS:
        content = table_bytes(dataset.tables[name])
        actual[name + ".jsonl"] = {
            "sha256": hashlib.sha256(content).hexdigest(),
            "bytes": len(content),
            "rows": len(dataset.tables[name]),
        }
    if actual != suite.dataset.table_files:
        raise ValueError("evaluation dataset facts differ from pinned ten tables")


def request_key(request, mandatory_filters=()) -> str:
    """Compare effective trusted scope plus explicit filters; reject empty intersections."""
    raw = QueryRequest.model_validate(request).model_dump(mode="json")
    if len(set(raw["metrics"])) != len(raw["metrics"]):
        raise ValueError("duplicate metrics")
    if len(set(raw["group_by"])) != len(raw["group_by"]):
        raise ValueError("duplicate dimensions")
    names = [item["dimension"] for item in raw["filters"]]
    if len(set(names)) != len(names):
        raise ValueError("duplicate filters")
    raw["metrics"] = sorted(raw["metrics"])
    raw["group_by"] = sorted(raw["group_by"])
    raw["period"].pop("kind")
    if raw["comparison"]:
        raw["comparison"].pop("basis")
        raw["comparison"]["period"].pop("kind")
    effective = {}
    for item in mandatory_filters:
        item = DimensionFilter.model_validate(item)
        effective[item.dimension] = set(item.values)
    for item in raw["filters"]:
        dimension, values = item["dimension"], set(item["values"])
        effective[dimension] = values & effective[dimension] if dimension in effective else values
        if not effective[dimension]:
            raise ValueError("explicit filter conflicts with mandatory scope")
    raw["filters"] = [
        {"dimension": name, "values": sorted(values)} for name, values in sorted(effective.items())
    ]
    return digest(raw)


def requests_match(expected, actual, mandatory_filters=()) -> bool:
    try:
        return Counter(request_key(item, mandatory_filters) for item in expected) == Counter(
            request_key(item, mandatory_filters) for item in actual
        )
    except (ValueError, TypeError, KeyError):
        return False

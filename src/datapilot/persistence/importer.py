"""Validated, atomic, serialized imports with manifest identity and DB readback."""

import hashlib
from pathlib import Path

from sqlalchemy import func, insert, select, text

from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.models import TABLE_MODELS
from datapilot.datasets.validate import validate_dataset
from datapilot.persistence.schema_v1 import RETAIL_TABLES, import_batches


def verify_rows(connection, dataset) -> dict:
    counts = {}
    for name, model in TABLE_MODELS.items():
        table = RETAIL_TABLES[name]
        stored = []
        for mapping in connection.execute(select(table)).mappings():
            values = dict(mapping)
            if name == "payment_allocations":
                values.pop("order_id")
            stored.append(model.model_validate(values))
        key = (
            (lambda row: row.org_id)
            if name == "organizations"
            else (lambda row: (row.org_id, row.id))
        )
        if sorted(stored, key=key) != sorted(dataset.tables[name], key=key):
            raise ValueError(f"database contents differ from dataset: {name}")
        counts[name] = len(stored)
    return counts


def import_bundle(engine, directory: Path) -> dict:
    dataset, manifest = load_bundle(directory)
    counts = validate_dataset(dataset)
    digest = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
    payments = dataset.index("payments")
    with engine.begin() as connection:
        connection.execute(text("SELECT pg_advisory_xact_lock(790410001)"))
        existing = (
            connection.execute(
                select(import_batches).where(import_batches.c.dataset_id == manifest.dataset_id)
            )
            .mappings()
            .first()
        )
        if existing is not None:
            if existing["manifest_sha256"] != digest or existing["row_counts"] != counts:
                raise ValueError("existing import manifest differs")
            verify_rows(connection, dataset)
            return {
                "dataset_id": manifest.dataset_id,
                "status": "already_imported",
                "row_counts": counts,
            }
        if connection.scalar(select(func.count()).select_from(RETAIL_TABLES["organizations"])):
            raise ValueError("retail database contains another batch; refusing replacement")
        for name in TABLE_MODELS:
            values = []
            for row in dataset.tables[name]:
                record = row.model_dump()
                if name == "payment_allocations":
                    record["order_id"] = payments[(row.org_id, row.payment_id)].order_id
                values.append(record)
            if values:
                connection.execute(insert(RETAIL_TABLES[name]), values)
        connection.execute(
            insert(import_batches).values(
                dataset_id=manifest.dataset_id, manifest_sha256=digest, row_counts=counts
            )
        )
        # Force deferred cross-row checks before readback, still in the same transaction.
        connection.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
        verify_rows(connection, dataset)
    return {"dataset_id": manifest.dataset_id, "status": "imported", "row_counts": counts}

"""Explicit owner-only statistics maintenance after a bulk dataset import."""

from sqlalchemy import text

from datapilot.persistence.schema_v1 import RETAIL_TABLES


def analyze_retail(engine):
    with engine.begin() as connection:
        if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
            raise ValueError("retail statistics maintenance requires the migration owner")
        for name in RETAIL_TABLES:
            connection.execute(text(f"ANALYZE retail.{name}"))
    return {"status": "analyzed", "tables": list(RETAIL_TABLES), "business_rows_changed": False}

"""Generate local-only demonstration scopes without printing bearer tokens."""

import json
import secrets
from pathlib import Path

from dotenv import dotenv_values, set_key

from datapilot.config import Settings
from datapilot.persistence.local import secrets_directory
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import load_catalog


def main():
    root = Path(__file__).resolve().parents[1]
    if Path.cwd().resolve() != root:
        raise SystemExit("Run from the project root")
    settings = Settings()
    catalog = load_catalog()
    path = secrets_directory(settings) / "semantic-access.json"
    if not path.exists():
        records = [
            {
                "token": secrets.token_urlsafe(36),
                "scope": {
                    "principal_id": "local-reference",
                    "label": "参考组织分析范围",
                    "org_id": "org_reference",
                    "metric_ids": [item.id for item in catalog.metrics],
                    "dimension_ids": [item.id for item in catalog.dimensions],
                    "mandatory_filters": [],
                },
            },
            {
                "token": secrets.token_urlsafe(36),
                "scope": {
                    "principal_id": "local-east",
                    "label": "背景组织华东分析范围",
                    "org_id": "org_background",
                    "metric_ids": ["paid_amount", "refund_amount", "net_sales", "paid_order_count"],
                    "dimension_ids": ["channel", "region", "category"],
                    "mandatory_filters": [{"dimension": "region", "values": ["east"]}],
                },
            },
        ]
        with path.open("x", encoding="utf-8") as file:
            json.dump({"principals": records}, file, ensure_ascii=False, indent=2)
    records = load_access(path)
    existing = dotenv_values(root / ".env", interpolate=False).get("DATAPILOT_SEMANTIC_ACCESS_FILE")
    if existing and Path(existing).resolve() != path.resolve():
        raise SystemExit("Existing semantic access configuration differs; refusing replacement")
    if not existing:
        set_key(
            root / ".env",
            "DATAPILOT_SEMANTIC_ACCESS_FILE",
            path.as_posix(),
            quote_mode="never",
            encoding="utf-8",
        )
    print(
        json.dumps(
            {
                "status": "configured",
                "principal_ids": [item.scope.principal_id for item in records],
                "tokens_printed": False,
            }
        )
    )


if __name__ == "__main__":
    main()

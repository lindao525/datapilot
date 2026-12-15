"""Real semantic metadata HTTP checks and read-only PostgreSQL result verification."""

import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.generate import local_time
from datapilot.datasets.reference import Period, build_events, selected, summarize
from datapilot.persistence.local import engine_for
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import PUBLISHED_SHA256, load_catalog
from datapilot.semantic.execute import execute_plan
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query

ROOT = Path(__file__).resolve().parents[1]


def call(base, path, token=None, body=None, extra_headers=None):
    headers = {"Content-Type": "application/json"} | (extra_headers or {})
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(
        base + path, data=json.dumps(body).encode() if body is not None else None, headers=headers
    )
    try:
        response = urlopen(request, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def main():
    if Path.cwd().resolve() != ROOT:
        raise SystemExit("Run from the DataPilot project root")
    settings = Settings()
    catalog = load_catalog()
    records = {item.scope.principal_id: item for item in load_access(settings.semantic_access_file)}
    full = records["local-reference"]
    east = records["local-east"]
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": [metric.id for metric in catalog.metrics],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "comparison": {
                "basis": "previous_period",
                "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
            },
            "group_by": ["channel"],
        }
    )
    internal_plan = plan_query(request, full.scope, catalog)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(DATAPILOT_PORT=str(port), DATAPILOT_DATABASE_ENABLED="true", PYTHONUTF8="1")
    path = settings.data_dir / "verification/05-api-process.log"
    observations = {}
    with path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "datapilot.cli"],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            deadline = time.monotonic() + 40
            while True:
                if process.poll() is not None:
                    raise AssertionError("Semantic verification API did not start")
                try:
                    if call(base, "/health/ready")[0] == 200:
                        break
                except (URLError, TimeoutError):
                    pass
                if time.monotonic() > deadline:
                    raise AssertionError("Semantic verification API startup timed out")
                time.sleep(0.3)
            for name, route, token, body, expected in [
                ("anonymous_denied", "/api/v1/semantic/catalog", None, None, 401),
                ("invalid_token_denied", "/api/v1/semantic/catalog", "invalid", None, 401),
                (
                    "full_catalog",
                    "/api/v1/semantic/catalog",
                    full.token.get_secret_value(),
                    None,
                    200,
                ),
                (
                    "restricted_catalog",
                    "/api/v1/semantic/catalog",
                    east.token.get_secret_value(),
                    None,
                    200,
                ),
                (
                    "ambiguous_sales",
                    "/api/v1/semantic/metrics/" + quote("销售额"),
                    full.token.get_secret_value(),
                    None,
                    409,
                ),
                (
                    "unpinned_alias_version",
                    "/api/v1/semantic/catalog?version=latest",
                    full.token.get_secret_value(),
                    None,
                    409,
                ),
                (
                    "hidden_metric_denied",
                    "/api/v1/semantic/metrics/paid_aov",
                    east.token.get_secret_value(),
                    None,
                    404,
                ),
                (
                    "plan",
                    "/api/v1/semantic/plans",
                    full.token.get_secret_value(),
                    request.model_dump(mode="json"),
                    200,
                ),
            ]:
                status, data = call(base, route, token, body)
                if status != expected:
                    raise AssertionError(f"Semantic HTTP check failed: {name}")
                observations[name] = {"status_code": status, "body": data}
            full_catalog = observations["full_catalog"]["body"]
            restricted = observations["restricted_catalog"]["body"]
            if len(full_catalog["metrics"]) != 8 or len(restricted["metrics"]) != 4:
                raise AssertionError("Metadata metric authorization not applied")
            if observations["plan"]["body"]["plan_id"] != internal_plan.plan_id:
                raise AssertionError("Plan identity differs across processes")
            if observations["plan"]["body"]["execution_status"] != "planned_not_executed":
                raise AssertionError("Planning endpoint claimed execution")
            bad = request.model_dump(mode="json") | {
                "org_id": "org_background",
                "sql": "not-accepted-sensitive-marker",
            }
            status, data = call(base, "/api/v1/semantic/plans", full.token.get_secret_value(), bad)
            if status != 422 or "not-accepted-sensitive-marker" in json.dumps(data):
                raise AssertionError("Request validation echoed input or accepted forged scope")
            observations["forged_scope_denied"] = {"status_code": status, "body": data}
            mtd = request.model_dump(mode="json") | {
                "period": {"kind": "month_to_date", "start": "2026-09-01", "end": "2026-09-15"}
            }
            status, data = call(base, "/api/v1/semantic/plans", full.token.get_secret_value(), mtd)
            if status != 422 or data["error"]["code"] != "incomparable_periods":
                raise AssertionError("Incomparable periods accepted")
            observations["incomparable_periods"] = {"status_code": status, "body": data}
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
    engine = engine_for(settings.analytics_database_url.get_secret_value())
    try:
        result = execute_plan(engine, internal_plan, full.scope, catalog)
        if (
            result["totals"]["net_sales"]["value"] != 25000
            or result["totals"]["paid_aov"]["value"] != "107.50"
        ):
            raise AssertionError("Compiled metrics differ from handwritten business facts")
        rows = {row["dimensions"]["channel"]: row["values"] for row in result["rows"]}
        if rows["store"]["net_sales_contribution"]["value"] != "1.045455":
            raise AssertionError("Contributions do not follow versioned semantics")
        east_request = QueryRequest.model_validate(
            {
                "catalog_version": catalog.version,
                "metrics": ["net_sales"],
                "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            }
        )
        east_result = execute_plan(
            engine, plan_query(east_request, east.scope, catalog), east.scope, catalog
        )
    finally:
        engine.dispose()
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    expected = summarize(
        selected(
            build_events(dataset),
            Period(local_time("2026-09-01"), local_time("2026-10-01")),
            "org_background",
            region_id="east",
        )
    )
    if east_result["totals"]["net_sales"]["value"] != expected["net_cents"]:
        raise AssertionError("Mandatory regional scope differs from independent facts")
    record = {
        "checked_at_utc": datetime.now(UTC).isoformat(),
        "result": "passed",
        "catalog_version": catalog.version,
        "catalog_sha256": PUBLISHED_SHA256[catalog.version],
        "metric_count": len(catalog.metrics),
        "dimension_count": len(catalog.dimensions),
        "http_checks": observations,
        "compiled_reference_result": result,
        "regional_scope_result": east_result,
        "regional_expected_net_cents": expected["net_cents"],
        "cross_process_plan_identity_verified": True,
        "verification_api_stopped": True,
        "tokens_or_database_passwords_recorded": False,
        "database_schema_changed": False,
        "model_called": False,
        "arbitrary_sql_endpoint_implemented": False,
        "production_identity_or_rls_implemented": False,
    }
    target = settings.data_dir / "verification/05-semantic-verification.json"
    target.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Stage 05 semantic verification passed: {target}")


if __name__ == "__main__":
    main()

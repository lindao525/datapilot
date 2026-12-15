"""Explicit paid live-model acceptance; never selected by pytest or ordinary startup."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import anyio
import httpx2
import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.factory import create_gateway
from datapilot.model.budget import BudgetLedger
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_model import model_calls
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import CURRENT_VERSION

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    (
        "channel_intent",
        "local-reference",
        "intent",
        "2026年9月按渠道统计净销售额，使用上海自然月。",
    ),
    ("channel_sql", "local-reference", "sql", "2026年9月按渠道统计净销售额，使用上海自然月。"),
    ("ambiguous_metric", "local-reference", "intent", "2026年9月销售额是多少？"),
    ("east_intent", "local-east", "intent", "2026年9月净销售额是多少？"),
)


def live_http(settings, records):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {key: value for key, value in os.environ.items() if not key.startswith("DATAPILOT_")}
    env.update(
        DATAPILOT_PORT=str(port),
        PYTHONUTF8="1",
        TEMP=str(settings.data_dir / "tmp"),
        TMP=str(settings.data_dir / "tmp"),
    )
    logfile = settings.data_dir / "verification/09-api-process.log"
    with logfile.open("w", encoding="utf-8") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "datapilot.cli"],
            cwd=ROOT,
            env=env,
            stdout=output,
            stderr=output,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            with httpx2.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=60, trust_env=False
            ) as c:
                for _ in range(100):
                    try:
                        if c.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    if process.poll() is not None:
                        raise RuntimeError("acceptance API failed to start")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("acceptance API readiness timeout")
                assert c.get("/api/v1/model/budget").status_code == 401
                full = {
                    "Authorization": "Bearer " + records["local-reference"].token.get_secret_value()
                }
                east = {"Authorization": "Bearer " + records["local-east"].token.get_secret_value()}
                rejected = c.post(
                    "/api/v1/model/proposals",
                    headers=east,
                    json={
                        "question": "查询净销售额",
                        "reference_date": "2026-10-23",
                        "mode": "sql",
                    },
                )
                assert rejected.status_code == 403
                assert rejected.json()["error"]["code"] == "sql_access_not_granted"
                assert c.get("/api/v1/model/budget", headers=full).status_code == 200
                results = []
                for name, principal, mode, question in CASES:
                    headers = {
                        "Authorization": "Bearer " + records[principal].token.get_secret_value()
                    }
                    response = c.post(
                        "/api/v1/model/proposals",
                        headers=headers,
                        json={"question": question, "reference_date": "2026-10-23", "mode": mode},
                    )
                    if response.status_code != 200:
                        # Safe static API error, never a raw provider exception/response.
                        code = response.json().get("error", {}).get("code", "unknown")
                        raise RuntimeError(f"live case {name} failed: {code}")
                    result = response.json()
                    assert result["execution_status"] == "proposed_not_executed"
                    assert result["proposal"]["outcome"] == (
                        "clarify" if name == "ambiguous_metric" else "ready"
                    )
                    results.append({"case": name, "principal": principal, "mode": mode, **result})
                return {"anonymous_budget": 401, "partial_sql": 403, "cases": results}
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


async def verify_candidates(settings, records, app, cases):
    checked = []
    for principal in ("local-reference", "local-east"):
        gateway = create_gateway(settings, records[principal].scope, app)
        async with gateway:
            for case in cases:
                if case["principal"] != principal:
                    continue
                p = case["proposal"]
                if p["outcome"] == "clarify":
                    assert p["query"] is None and p["sql"] is None
                    checked.append({"case": case["case"], "executed": False})
                    continue
                if case["mode"] == "intent":
                    q = p["query"]
                    assert q["metrics"] == ["net_sales"]
                    assert q["period"] == {
                        "kind": "calendar_month",
                        "start": "2026-09-01",
                        "end": "2026-10-01",
                    }
                    result = await gateway.call("query_metrics", {"request": q})
                    assert result.code == "ok", result.code
                    expected = 25000 if principal == "local-reference" else 16182960
                    assert result.data["totals"]["net_sales"]["value"] == expected
                    if principal == "local-reference":
                        assert q["group_by"] == ["channel"]
                        assert result.data["row_count"] == len(result.data["rows"]) == 3
                        assert {
                            r["dimensions"]["channel"]: r["values"]["net_sales"]["value"]
                            for r in result.data["rows"]
                        } == {"mall": 8000, "online": 25000, "store": -8000}
                else:
                    result = await gateway.call(
                        "query_sql", {"catalog_version": CURRENT_VERSION, "sql": p["sql"]}
                    )
                    assert result.code == "ok", result.code
                    assert result.data["columns"] == ["channel_id", "net_cents"]
                    rows = result.data["rows"]
                    assert result.data["row_count"] == len(rows) == 3
                    assert all(len(row) == 2 for row in rows)
                    assert len({row[0] for row in rows}) == 3
                    assert {row[0]: Decimal(str(row[1])) for row in rows} == {
                        "mall": Decimal("8000"),
                        "online": Decimal("25000"),
                        "store": Decimal("-8000"),
                    }
                checked.append(
                    {
                        "case": case["case"],
                        "executed": True,
                        "client_call_id": result.client_call_id,
                        "server_call_id": result.server_call_id,
                        "data": result.data,
                    }
                )
        assert gateway.cleanup_ok
    return checked


async def main(resume=False):
    settings = Settings()
    if not settings.model_enabled:
        raise RuntimeError("enable DATAPILOT_MODEL_ENABLED locally before explicit live acceptance")
    records = {r.scope.principal_id: r for r in load_access(settings.semantic_access_file)}
    app = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    try:
        with reader.connect() as c:
            assert c.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            before = verify_rows(c, dataset)
        checkpoint = settings.data_dir / "verification/09-live-candidates.json"
        if resume:
            http = json.loads(checkpoint.read_text(encoding="utf-8"))
        else:
            http = await anyio.to_thread.run_sync(live_http, settings, records)
            checkpoint.write_text(
                json.dumps(http, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        assert {case["case"] for case in http["cases"]} == {case[0] for case in CASES}
        with app.connect() as c:
            for case in http["cases"]:
                receipt = case["receipt"]
                row = (
                    c.execute(
                        sa.select(model_calls).where(
                            model_calls.c.call_id == receipt["model_call_id"]
                        )
                    )
                    .mappings()
                    .one()
                )
                assert row["state"] == "settled" and row["code"] == "ok"
                assert row["principal_id"] == case["principal"]
                assert row["actual_micro"] == receipt["cost_micro_cny"]
                assert row["profile_sha256"] == receipt["profile_sha256"]
        checked = await verify_candidates(settings, records, app, http["cases"])
        with reader.connect() as c:
            assert verify_rows(c, dataset) == before
        with app.connect() as c:
            # Include early failed live attempts. Their known usage must not disappear.
            history = [
                dict(r)
                for r in c.execute(
                    sa.select(
                        model_calls.c.call_id,
                        model_calls.c.state,
                        model_calls.c.code,
                        model_calls.c.input_tokens,
                        model_calls.c.output_tokens,
                        model_calls.c.actual_micro,
                        model_calls.c.profile_sha256,
                    ).order_by(model_calls.c.created_at)
                ).mappings()
            ]
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "http": http,
            "executions": checked,
            "budget": BudgetLedger(app).snapshot(),
            "all_project_live_calls": history,
            "business_rows_unchanged": before,
            "scope": (
                "four live cases on one synthetic batch; "
                "not a quality percentage or performance benchmark"
            ),
        }
        destination = settings.data_dir / "verification/09-model-verification.json"
        destination.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "live_cases": len(CASES),
                    "all_project_calls": len(history),
                    "cost_micro_cny": report["budget"]["total_actual_micro"],
                    "record": str(destination),
                }
            )
        )
    finally:
        app.dispose()
        reader.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true", help="send four billable model requests")
    mode.add_argument(
        "--resume",
        action="store_true",
        help="verify saved live candidates without a new model request",
    )
    anyio.run(main, parser.parse_args().resume)

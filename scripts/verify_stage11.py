"""Explicit live HTTP acceptance of the actual LangGraph parent and child workflows."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx2
import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.model.budget import BudgetLedger
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_model import model_calls
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "relative_channel": ("local-reference", "intent", "上个月各渠道的净销售额是多少？"),
    "all_core_metrics": (
        "local-reference",
        "intent",
        "查询2026年9月支付商品金额、成功退款商品金额、净销售额、支付订单数和支付客单价。",
    ),
    "comparison": (
        "local-reference",
        "intent",
        "对比2026年9月与2026年8月的净销售额，给出净销售额、净额变化值和变化率，以8月为基期。",
    ),
    "empty_period": (
        "local-reference",
        "intent",
        "查询2026年7月净销售额、支付订单数和支付客单价。",
    ),
    "east_scope": ("local-east", "intent", "查询2026年9月净销售额。"),
    "ambiguous": ("local-reference", "intent", "上个月销售额是多少？"),
    "unsupported": ("local-reference", "intent", "查询2026年9月库存周转天数。"),
    "sql_channel": ("local-reference", "sql", "查询2026年9月各渠道净销售额。"),
}


def verify_case(name, result):
    expected_status = {"ambiguous": "clarification_required", "unsupported": "unsupported"}.get(
        name, "completed"
    )
    assert result["status"] == expected_status, (name, result.get("error"))
    flow = result["evidence"]["workflow"]
    assert flow["engine"] == "langgraph"
    assert flow["version"] == "datapilot-query-graph-1.0.0"
    assert flow["termination"] == "graph_terminal" and flow["checkpointed"] is False
    assert flow["terminal"] == result["status"]
    if name in ("ambiguous", "unsupported"):
        expected_nodes = ["model_intent", "clarification" if name == "ambiguous" else "unsupported"]
    else:
        expected_nodes = ["model_intent", "normalize", "tools", "semantic_plan"]
        if name == "sql_channel":
            expected_nodes += ["model_sql", "query_sql"]
        expected_nodes += ["query_metrics", "answer", "completed"]
    assert flow["visited_nodes"] == expected_nodes
    assert flow["step_count"] == len(expected_nodes)
    models = result["evidence"]["model_calls"]
    assert len(models) == (2 if name == "sql_channel" else 1)
    if expected_status != "completed":
        assert result["answer"] is None and result["clarification"]
        assert not result["evidence"]["tool_calls"]
        return
    answer = result["answer"]
    assert answer["is_synthetic"] is True
    assert answer["period"]["business_timezone"] == "Asia/Shanghai"
    assert answer["provenance"]["execution_source"] == "postgresql_compiled_semantics"
    totals = answer["totals"]
    if name in ("relative_channel", "sql_channel"):
        assert answer["period"]["start_inclusive"] == "2026-09-01"
        assert answer["period"]["end_exclusive"] == "2026-10-01"
        assert answer["table"]["row_count"] == len(answer["table"]["rows"]) == 3
        assert {
            r["dimensions"]["channel"]: r["values"]["net_sales"]["value"]
            for r in answer["table"]["rows"]
        } == {
            "mall": 8000,
            "online": 25000,
            "store": -8000,
        }
        assert totals["net_sales"]["value"] == 25000
        assert totals["net_sales"]["display_value"] == "250.00"
    elif name == "all_core_metrics":
        assert {key: value["value"] for key, value in totals.items()} == {
            "paid_amount": 43000,
            "refund_amount": 18000,
            "net_sales": 25000,
            "paid_order_count": 4,
            "paid_aov": "107.50",
        }
    elif name == "comparison":
        assert {key: value["value"] for key, value in totals.items()} == {
            "net_sales": 25000,
            "net_sales_change": -22000,
            "net_sales_growth": "-0.468085",
        }
        assert answer["comparison"]["period"]["start_inclusive"] == "2026-08-01"
        assert totals["net_sales_growth"]["display_value"] == "-46.8085"
    elif name == "empty_period":
        assert totals["net_sales"]["value"] == 0
        assert totals["paid_order_count"]["value"] == 0
        assert totals["paid_aov"]["value"] is None
        assert totals["paid_aov"]["unavailable_reason"] == "no_paid_orders"
    elif name == "east_scope":
        assert totals["net_sales"]["value"] == 16182960
    tools = result["evidence"]["tool_calls"]
    assert [t["tool"] for t in tools] == (
        ["plan_metrics", "query_sql", "query_metrics"]
        if name == "sql_channel"
        else ["plan_metrics", "query_metrics"]
    )
    assert all(t["code"] == "ok" and t["server_call_id"] for t in tools)
    if name == "sql_channel":
        assert result["evidence"]["sql_verification"]["shared_database_snapshot"] is False


def main(args):
    settings = Settings()
    records = {r.scope.principal_id: r for r in load_access(settings.semantic_access_file)}
    directory = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
    dataset, _ = load_bundle(directory)
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    app = engine_for(settings.database_url.get_secret_value())
    checkpoint = settings.data_dir / "verification/11-live-cases.json"
    saved = (
        json.loads(checkpoint.read_text(encoding="utf-8"))
        if checkpoint.exists()
        else {
            "cases": {},
            "attempts": [],
            "baseline_cost_micro_cny": BudgetLedger(app).snapshot()["total_actual_micro"],
        }
    )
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
    process = None
    try:
        with reader.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
            before = verify_rows(connection, dataset)
        logfile = settings.data_dir / "verification/11-api-process.log"
        with logfile.open("w", encoding="utf-8") as output:
            process = subprocess.Popen(
                [sys.executable, "-m", "datapilot.cli"],
                cwd=ROOT,
                env=env,
                stdout=output,
                stderr=output,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            with httpx2.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=180, trust_env=False
            ) as client:
                for _ in range(150):
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    if process.poll() is not None:
                        raise RuntimeError("verification API startup failed")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("verification API readiness timeout")

                def auth(principal):
                    return {
                        "Authorization": "Bearer " + records[principal].token.get_secret_value()
                    }

                assert client.post("/api/v1/queries", json={}).status_code == 401
                assert (
                    client.post(
                        "/api/v1/queries",
                        headers=auth("local-east"),
                        json={
                            "question": "查询2026年9月净销售额",
                            "reference_date": "2026-10-23",
                            "mode": "sql",
                        },
                    ).status_code
                    == 403
                )
                assert client.get("/api/v1/queries/workflow").status_code == 401
                topology_response = client.get(
                    "/api/v1/queries/workflow", headers=auth("local-reference")
                )
                assert topology_response.status_code == 200
                compiled_topology = topology_response.json()
                assert compiled_topology["engine"] == "langgraph"
                assert len(compiled_topology["parent_node_names"]) == 7
                assert len(compiled_topology["child_node_names"]) == 5
                for label in ("parent", "child"):
                    (settings.data_dir / f"verification/11-{label}-graph.mmd").write_text(
                        compiled_topology[label + "_mermaid"], encoding="utf-8"
                    )
                selected = [args.case] if args.case else list(CASES)
                if args.live:
                    for name in selected:
                        principal, mode, question = CASES[name]
                        response = client.post(
                            "/api/v1/queries",
                            headers=auth(principal),
                            json={
                                "question": question,
                                "reference_date": "2026-10-23",
                                "mode": mode,
                            },
                        )
                        result = response.json()
                        saved["cases"][name] = {
                            "principal": principal,
                            "http_status": response.status_code,
                            "result": result,
                        }
                        saved["attempts"].append(
                            {
                                "case": name,
                                "http_status": response.status_code,
                                "query_id": result.get("query_id"),
                                "status": result.get("status"),
                            }
                        )
                        checkpoint.write_text(
                            json.dumps(saved, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                        )
                        print(
                            json.dumps(
                                {
                                    "case": name,
                                    "http_status": response.status_code,
                                    "status": result.get("status"),
                                    "error_code": (result.get("error") or {}).get("code"),
                                }
                            ),
                            flush=True,
                        )
                        verify_case(name, result)
                histories, seen_models, seen_queries = {}, set(), set()
                for name in selected:
                    case = saved["cases"][name]
                    assert case["http_status"] == 200
                    assert case["principal"] == CASES[name][0]
                    result = case["result"]
                    verify_case(name, result)
                    identifier = result["query_id"]
                    assert identifier not in seen_queries
                    seen_queries.add(identifier)
                    response = client.get(
                        "/api/v1/queries/" + identifier, headers=auth(case["principal"])
                    )
                    assert response.status_code == 200
                    history = response.json()
                    assert history["result"] == result and history["status"] == result["status"]
                    events = history["events"]
                    assert [e["sequence"] for e in events] == list(range(1, len(events) + 1))
                    assert events[0]["stage"] == "started" and events[-1]["stage"] == "finished"
                    other = (
                        "local-east"
                        if case["principal"] == "local-reference"
                        else "local-reference"
                    )
                    assert (
                        client.get("/api/v1/queries/" + identifier, headers=auth(other)).status_code
                        == 404
                    )
                    for receipt in result["evidence"]["model_calls"]:
                        assert receipt["model_call_id"] not in seen_models
                        seen_models.add(receipt["model_call_id"])
                        with app.connect() as connection:
                            row = (
                                connection.execute(
                                    sa.select(model_calls).where(
                                        model_calls.c.call_id == UUID(receipt["model_call_id"])
                                    )
                                )
                                .mappings()
                                .one()
                            )
                        assert row["state"] == "settled" and row["code"] == "ok"
                        assert row["actual_micro"] == receipt["cost_micro_cny"]
                        scope = records[case["principal"]].scope
                        assert row["principal_id"] == scope.principal_id
                        assert row["org_id"] == scope.org_id and row["scope_sha256"] == digest(
                            scope
                        )
                        assert row["profile_sha256"] == receipt["profile_sha256"]
                        assert row["input_tokens"] == receipt["input_tokens"]
                        assert row["output_tokens"] == receipt["output_tokens"]
                    if result["status"] == "completed":
                        batch = result["evidence"]["data_batch"]
                        assert batch["dataset_id"] == directory.name
                        assert (
                            batch["manifest_sha256"]
                            == hashlib.sha256(
                                (directory / "manifest.json").read_bytes()
                            ).hexdigest()
                        )
                    histories[name] = history
                attempts = []
                model_ids = set()
                for attempt in saved["attempts"]:
                    if not attempt["query_id"]:
                        continue
                    response = client.get(
                        "/api/v1/queries/" + attempt["query_id"],
                        headers=auth(CASES[attempt["case"]][0]),
                    )
                    assert response.status_code == 200
                    history = response.json()
                    attempts.append({"case": attempt["case"], **history})
                    for event in history["events"]:
                        if event["links"].get("model_call_id"):
                            model_ids.add(UUID(event["links"]["model_call_id"]))
                with app.connect() as connection:
                    model_history = [
                        dict(row)
                        for row in connection.execute(
                            sa.select(
                                model_calls.c.call_id,
                                model_calls.c.state,
                                model_calls.c.code,
                                model_calls.c.input_tokens,
                                model_calls.c.output_tokens,
                                model_calls.c.actual_micro,
                            ).where(model_calls.c.call_id.in_(model_ids))
                        ).mappings()
                    ]
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == before
        budget = BudgetLedger(app).snapshot()
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "cases": saved["cases"],
            "attempts": saved["attempts"],
            "attempt_histories": attempts,
            "course_model_calls": model_history,
            "verified_histories": histories,
            "business_rows_unchanged": before,
            "budget": budget,
            "baseline_cost_micro_cny": saved["baseline_cost_micro_cny"],
            "course_cost_micro_cny": budget["total_actual_micro"]
            - saved["baseline_cost_micro_cny"],
            "all_cases_verified": set(histories) == set(CASES),
            "compiled_topology": compiled_topology,
            "scope": (
                "fixed synthetic batch; sample cases are not an accuracy or performance benchmark"
            ),
        }
        destination = settings.data_dir / "verification/11-query-verification.json"
        destination.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "cases_verified": len(histories),
                    "course_cost_micro_cny": report["course_cost_micro_cny"],
                    "project_cost_micro_cny": budget["total_actual_micro"],
                }
            )
        )
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        reader.dispose()
        app.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--live", action="store_true", help="send billable natural-language HTTP queries"
    )
    mode.add_argument(
        "--resume",
        action="store_true",
        help="validate saved HTTP cases/history without model calls",
    )
    parser.add_argument(
        "--case", choices=tuple(CASES), help="limit live requests or saved validation to one case"
    )
    main(parser.parse_args())

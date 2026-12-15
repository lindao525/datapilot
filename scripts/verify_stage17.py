"""Lesson 17 chart acceptance. Only --live admits two new paid tasks.

--inspect UUID starts an owned API and Chromium, reads one existing task, and
never starts a Worker. --resume reads PostgreSQL/audit/saved browser evidence
and rebuilds charts in memory: no HTTP, processes, graph, Redis or model calls.
Failed paid admissions are preserved and never automatically resubmitted.
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
import sqlalchemy as sa
from verify_stage14 import ledger_snapshot, model_ids, write_json
from verify_stage15 import assert_no_other_active, child_environment, dispatch_snapshot
from verify_stage16 import identity, status

from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.charts import ChartBundle, build_charts
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.journal import CallJournal
from datapilot.model.budget import BudgetLedger
from datapilot.model.contracts import cost_micro
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.recovery.store import JobStore
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/interaction_demo_worker.py"
BROWSER = ROOT / "scripts/verify_charts17.mjs"
ENDPOINT = "/api/v1/tasks"
NORMAL = "06c3e52e-4665-43fa-899f-f48d0e3b07d6"
CEILING = 10
CASES = {
    "comparison": {
        "question": (
            "在一个指标查询步骤内，比较2026年9月相对8月的各渠道净销售额(net_sales)、"
            "净额变化值、变化率及变化贡献率。按渠道分组，含上一期比较"
            "（comparison.basis=previous_period，基期2026-08-01至2026-09-01，"
            "本期2026-09-01至2026-10-01）。核对渠道变化加总与总体一致，"
            "只陈述数值构成，不推断因果。"
        ),
        "models": 2,
        "tools": 2,
        "ceiling": 3,
    },
    "gap_trend": {
        "question": (
            "先查询2026年8月净销售额(net_sales)，完成后再查询2026年10月净销售额。"
            "请使用两个有依赖的独立查询步骤，第二步依赖第一步，最后展示这两个自然月事实。"
            "8月期间为2026-08-01至2026-09-01，10月为2026-10-01至2026-11-01，"
            "均为左闭右开的完整calendar_month。"
            "只观察8月和10月，不查询9月，不查询比较指标；保留9月未观测的缺口，"
            "不要补零，也不要连接跨缺口的折线，不推断原因。"
        ),
        "models": 3,
        "tools": 4,
        "ceiling": 4,
    },
}
SAFE_STAGE = "startup"


def stage(name):
    global SAFE_STAGE
    SAFE_STAGE = name


@contextmanager
def owned(settings, role, label):
    """Own identity-checked processes; stop cooperatively, with no kill fallback."""
    control = settings.data_dir / "verification" / f"17-process-{label}-{uuid4().hex}"
    control.mkdir(parents=True)
    cli, port = role == "ordinary-worker", None
    if cli:
        command = [
            sys.executable,
            "-m",
            "datapilot.tasks.cli",
            "--stop-file",
            str(control / "stop"),
            "--identity-file",
            str(control / "identity.json"),
        ]
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = [
            sys.executable,
            str(HELPER),
            "--role",
            "api",
            "--control-dir",
            str(control),
            "--port",
            str(port),
        ]
    with (settings.data_dir / "verification/17-processes.log").open("a", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=child_environment(settings),
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        handle = {"process": process, "control": control, "port": port}
        try:
            handle["identity"] = identity(process, control, cli)
            write_json(control / "verified-startup.json", handle["identity"])
            yield handle
        finally:
            if process.poll() is None:
                (control / "stop").write_text("stop\n", encoding="ascii")
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("owned_process_graceful_drain_timeout") from None


@contextmanager
def api(settings, label):
    with owned(settings, "api", label) as handle:
        with httpx2.Client(
            base_url=f"http://127.0.0.1:{handle['port']}", timeout=30, trust_env=False
        ) as client:
            until = time.monotonic() + 40
            while time.monotonic() < until:
                if handle["process"].poll() is not None:
                    raise RuntimeError("owned_api_exited_before_ready")
                try:
                    if client.get("/health/ready").status_code == 200:
                        break
                except httpx2.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("owned_api_readiness_timeout")
            yield client, handle


def browser(settings, base, query_id, mode, destination, handle):
    binary = os.environ.get(
        "DATAPILOT_NODE_BINARY",
        "C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe",
    )
    environment = child_environment(settings)
    environment.update(
        DATAPILOT_BROWSER_PRINCIPAL="local-reference",
        PLAYWRIGHT_BROWSERS_PATH=str(settings.data_dir / "cache/ms-playwright"),
    )
    proof = handle["control"] / "17-browser-server.json"
    write_json(
        proof,
        {
            "base_url": base,
            "api_identity": handle["identity"],
            "control": str(handle["control"]),
            "query_id": query_id,
        },
    )
    environment["DATAPILOT_CHART_SERVER_PROOF"] = str(proof)
    completed = subprocess.run(
        [
            binary,
            str(BROWSER),
            "--base-url",
            base,
            "--query-id",
            query_id,
            "--mode",
            mode,
            "--output",
            str(destination),
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    if completed.returncode != 0:
        raise RuntimeError("browser_acceptance_failed_see_saved_safe_report")


def wait_completed(engine, query_id, process):
    until = time.monotonic() + 250
    while time.monotonic() < until:
        job = ledger_snapshot(engine, query_id)["job"]
        delivery = dispatch_snapshot(engine, query_id)[-1]
        if job["status"] == "completed" and delivery["status"] == "done":
            return
        if job["status"] in {"failed", "cancelled", "blocked", "suspended"}:
            raise RuntimeError("paid_task_did_not_complete_see_saved_ledger")
        if process.poll() is not None:
            raise RuntimeError("owned_worker_exited_early")
        time.sleep(0.1)
    raise RuntimeError("paid_task_terminal_timeout")


def source_proof(reader, scope):
    """Independent fixed read-only SQL over the verified retail event view."""
    assert not scope.mandatory_filters, "reference acceptance expects unfiltered reference scope"
    query = sa.text("""
        SELECT channel_id,
               COALESCE(SUM(CASE WHEN kind='payment' THEN amount_cents ELSE 0 END),0)::bigint paid,
               COALESCE(SUM(CASE WHEN kind='refund' THEN amount_cents ELSE 0 END),0)::bigint
                 refunded
        FROM retail.metric_events
        WHERE org_id=:org AND occurred_at >= CAST(:start AS timestamptz)
          AND occurred_at < CAST(:end AS timestamptz)
        GROUP BY channel_id ORDER BY channel_id
    """)
    months = {}
    with reader.connect() as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout='5000ms'")
        for month in (8, 9, 10):
            rows = connection.execute(
                query,
                {
                    "org": scope.org_id,
                    "start": f"2026-{month:02d}-01T00:00:00+08:00",
                    "end": f"2026-{month + 1:02d}-01T00:00:00+08:00",
                },
            ).mappings()
            groups = {row["channel_id"]: int(row["paid"] - row["refunded"]) for row in rows}
            months[str(month)] = {"groups": groups, "net_sales_cents": sum(groups.values())}
    assert months["8"]["net_sales_cents"] == 47000
    assert months["9"]["net_sales_cents"] == 25000
    assert months["9"]["groups"] == {"mall": 8000, "online": 25000, "store": -8000}
    return {
        "sql_template_sha256": hashlib.sha256(query.text.encode()).hexdigest(),
        "method": "fixed read-only payment sum minus successful refund event sum",
        "business_timezone": "Asia/Shanghai",
        "months": months,
    }


def snapshot(settings, engine, scope, query_id):
    return {
        "task": status(settings, engine, scope, query_id),
        "ledger": ledger_snapshot(engine, query_id),
        "dispatches": dispatch_snapshot(engine, query_id),
        "journal": QueryJournal(engine).read(query_id, scope),
    }


def verify_execution(settings, engine, scope, query_id, current, definition=None):
    task, ledger = current["task"], current["ledger"]
    result = task["result"]
    assert task["status"] == result["status"] == "completed"
    assert result["answer"]["is_synthetic"] is True
    batch = result["evidence"]["data_batch"]
    assert batch == QueryJournal(engine).data_batch()
    manifest = settings.data_dir / "datasets/retail-v1-s20261023-n1000/manifest.json"
    assert batch["manifest_sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert digest(result) == task["result_sha256"] == ledger["job"]["result_sha256"]
    assert current["journal"]["result"] == result
    assert sum(event["stage"] == "finished" for event in current["journal"]["events"]) == 1
    assert current["dispatches"][-1]["status"] == "done"
    calls, tools = ledger["model_calls"], result["evidence"]["tool_calls"]
    assert ledger["job"]["model_count"] == len(calls)
    assert ledger["job"]["tool_count"] == len(tools)
    if definition:
        assert len(calls) == definition["models"] and len(tools) == definition["tools"]
    assert ledger["job"]["reserved_micro"] == task["budget"]["reserved_micro_cny"] == 0
    assert len(ledger["operations"]) == len(calls) + len(tools)
    assert all(row["status"] == "succeeded" for row in ledger["operations"])
    assert len({row["op_key"] for row in ledger["operations"]}) == len(ledger["operations"])
    assert len(ledger["attempts"]) == 1
    cost = 0
    for row in calls:
        assert row["state"] == "settled" and row["code"] == "ok"
        assert row["scope_sha256"] == digest(scope) and row["principal_id"] == scope.principal_id
        assert row["actual_micro"] == cost_micro(row["input_tokens"], row["output_tokens"])
        receipts = [
            receipt for receipt in ledger["receipts"] if receipt["model_call_id"] == row["call_id"]
        ]
        assert len(receipts) == 1 and receipts[0]["actual_micro"] == row["actual_micro"]
        cost += row["actual_micro"]
    assert cost == ledger["job"]["cost_micro"] == task["budget"]["known_cost_micro_cny"]
    assert {row["model_call_id"] for row in result["evidence"]["model_calls"]} == model_ids(ledger)
    assert [row["tool"] for row in tools] == ["plan_metrics", "query_metrics"] * (len(tools) // 2)
    server_ids = set()
    for tool in tools:
        rows = CallJournal(engine).read(tool["client_call_id"], scope)
        assert len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"}
        final = next(row for row in rows if row["phase"] == "finished")
        assert final["code"] == "ok" and final["attempt"] == 1
        assert str(final["server_call_id"]) == tool["server_call_id"]
        server_ids.add(tool["server_call_id"])
    audits = {identifier: [] for identifier in server_ids}
    for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
        for line in path.read_text("utf-8").splitlines():
            item = json.loads(line)
            if item["call_id"] in server_ids:
                audits[item["call_id"]].append(item)
    assert all(
        len(rows) == 2
        and [r["event"] for r in rows] == ["started", "finished"]
        and rows[-1]["code"] == "ok"
        for rows in audits.values()
    )
    return {
        "query_id": query_id,
        "model_calls": len(calls),
        "tool_calls": len(tools),
        "cost_micro_cny": cost,
        "mcp_audit_pairs": len(server_ids),
    }


def verify_chart_facts(name, current, bundle, proof):
    result = current["task"]["result"]
    sections = result["answer"]["sections"]
    charts = bundle["charts"]
    if name == "comparison":
        # The canonical comparison returns the union of both queried periods'
        # groups. An absent SQL aggregate group has no events in that observed
        # period, whose published additive net_sales empty policy is zero.
        # This never creates an observation for an unqueried month.
        channels = set(proof["months"]["8"]["groups"]) | set(proof["months"]["9"]["groups"])
        source_groups = {
            month: {
                channel: proof["months"][month]["groups"].get(channel, 0) for channel in channels
            }
            for month in ("8", "9")
        }
        assert all(
            sum(groups.values()) == proof["months"][month]["net_sales_cents"]
            for month, groups in source_groups.items()
        )
        assert len(sections) == len(result["plan"]) == 1
        answer = sections[0]["answer"]
        comparison = answer["analysis"]["comparison"]
        assert comparison["current"] == proof["months"]["9"]["net_sales_cents"]
        assert comparison["baseline"] == proof["months"]["8"]["net_sales_cents"]
        assert comparison["change"] == -22000
        groups = answer["analysis"]["contribution"]["groups"]
        assert sum(row["change"] for row in groups) == -22000
        for row in groups:
            channel = row["dimensions"]["channel"]
            assert row["current"] == source_groups["9"][channel]
            assert row["baseline"] == source_groups["8"][channel]
            assert row["change"] == row["current"] - row["baseline"]
            ratio = (Decimal(row["change"]) / Decimal(-22000)).quantize(
                Decimal("0.000001"), rounding=ROUND_HALF_UP
            )
            assert Decimal(row["contribution"]) == ratio
        assert {chart["type"] for chart in charts} == {
            "grouped_bar",
            "period_comparison",
            "contribution_bar",
            "time_series",
        }
        grouped = next(
            chart
            for chart in charts
            if chart["type"] == "grouped_bar" and chart["metric"]["id"] == "net_sales"
        )
        assert {
            point["dimensions"]["channel"]: int(point["exact"]) for point in grouped["points"]
        } == source_groups["9"]
        period_chart = next(chart for chart in charts if chart["type"] == "period_comparison")
        assert len(period_chart["points"]) == len(channels) * 2
        for point in period_chart["points"]:
            month = "8" if point["series"] == "baseline" else "9"
            assert int(point["exact"]) == source_groups[month][point["dimensions"]["channel"]]
        contributions = next(chart for chart in charts if chart["type"] == "contribution_bar")
        assert sum(int(point["exact"]) for point in contributions["points"]) == -22000
        for point in contributions["points"]:
            channel = point["dimensions"]["channel"]
            change = source_groups["9"][channel] - source_groups["8"][channel]
            assert int(point["exact"]) == change
            assert Decimal(point["contribution_ratio"]) == (
                Decimal(change) / Decimal(-22000)
            ).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    elif name == "gap_trend":
        assert len(sections) == len(result["plan"]) == 2
        assert result["plan"][1]["depends_on"] == [result["plan"][0]["step_id"]]
        assert {section["answer"]["period"]["start_inclusive"] for section in sections} == {
            "2026-08-01",
            "2026-10-01",
        }
        chart = next(
            chart
            for chart in charts
            if chart["type"] == "time_series" and chart["metric"]["id"] == "net_sales"
        )
        assert chart["links"] == [] and "incomparable_gaps" in chart["warnings"]
        assert [(point["period"]["start"], point["exact"]) for point in chart["points"]] == [
            ("2026-08-01", str(proof["months"]["8"]["net_sales_cents"])),
            ("2026-10-01", str(proof["months"]["10"]["net_sales_cents"])),
        ]
    elif name == "normal":
        answer = sections[0]["answer"]
        assert answer["totals"]["net_sales"]["value"] == 25000
        chart = next(
            chart
            for chart in charts
            if chart["type"] == "grouped_bar" and chart["metric"]["id"] == "net_sales"
        )
        assert sorted(point["exact"] for point in chart["points"]) == ["-8000", "25000", "8000"]
        assert {
            point["dimensions"]["channel"]: int(point["exact"]) for point in chart["points"]
        } == proof["months"]["9"]["groups"]
    return {
        "types": sorted({chart["type"] for chart in charts}),
        "charts": len(charts),
        "points": sum(len(chart["points"]) for chart in charts),
        "canonical_source_values_verified": True,
    }


def rebuild(current, scope):
    task = current["task"]
    bundle = build_charts(task["result"], scope, task["result_sha256"])
    assert ChartBundle.model_validate(bundle).model_dump(mode="json") == bundle
    assert bundle == build_charts(task["result"], scope, task["result_sha256"])
    assert bundle["query_id"] == task["query_id"]
    assert bundle["result_sha256"] == task["result_sha256"]
    assert bundle["source"]["data_batch"] == task["result"]["evidence"]["data_batch"]
    assert bundle["source"]["model_call_refs"] == task["result"]["evidence"]["model_call_refs"]
    assert (
        bundle["source"]["catalog_sha256"] == PUBLISHED_SHA256[bundle["source"]["catalog_version"]]
    )
    assert set(bundle["source"]["step_ids"]) == {row["step_id"] for row in task["result"]["plan"]}
    assert set(bundle["source"]["plan_ids"]) == {
        row["answer"]["provenance"]["plan_id"] for row in task["result"]["answer"]["sections"]
    }
    return bundle


def negative_ids(settings):
    source = settings.data_dir / "verification/16-live-cases.json"
    evidence = json.loads(source.read_text("utf-8"))
    return {
        name: evidence["cases"][name]["tasks"][0]["query_id"]
        for name in ("queued_cancel", "clarification")
    }


def inspect_http(settings, engine, selected, records, client, query_id):
    before = snapshot(settings, engine, selected.scope, query_id)
    budget_before = BudgetLedger(engine).snapshot()
    assert budget_before["total_limit_micro"] == 100_000_000
    assert budget_before["daily_limit_micro"] == 10_000_000
    auth = {"Authorization": "Bearer " + selected.token.get_secret_value()}
    route = f"{ENDPOINT}/{query_id}/charts"
    first = client.get(route, headers=auth)
    second = client.get(route, headers=auth)
    assert first.status_code == second.status_code == 200
    assert first.content == second.content
    bundle = first.json()
    assert bundle == rebuild(before, selected.scope)
    assert client.get(route).status_code == 401
    other = next(
        row for row in records.values() if row.scope.principal_id != selected.scope.principal_id
    )
    denied = client.get(
        route, headers={"Authorization": "Bearer " + other.token.get_secret_value()}
    )
    assert denied.status_code == 404
    negatives = {}
    for name, identifier in negative_ids(settings).items():
        original = snapshot(settings, engine, selected.scope, identifier)
        response = client.get(f"{ENDPOINT}/{identifier}/charts", headers=auth)
        assert response.status_code == 409
        assert "charts" not in response.json()
        assert snapshot(settings, engine, selected.scope, identifier) == original
        negatives[name] = {"query_id": identifier, "http_status": 409, "unchanged": True}
    assert snapshot(settings, engine, selected.scope, query_id) == before
    assert BudgetLedger(engine).snapshot() == budget_before
    return (
        before,
        bundle,
        {
            "repeated_bytes_sha256": hashlib.sha256(first.content).hexdigest(),
            "bundle_sha256": digest(bundle),
            "same_bytes": True,
            "unauthenticated": 401,
            "cross_scope": 404,
            "non_answer_tasks": negatives,
            "no_state_mutation": True,
            "global_budget_unchanged": budget_before,
        },
    )


def all_ledgers(engine, saved):
    ledgers, calls = {}, {}
    for attempt in saved["attempts"]:
        if attempt.get("query_id"):
            identifier = attempt["query_id"]
            ledger = ledger_snapshot(engine, identifier)
            ledgers[identifier] = ledger
            calls.update({row["call_id"]: row for row in ledger["model_calls"]})
    return ledgers, calls


def inspect_one(settings, engine, selected, records, saved, destination, query_id, name, proof):
    stage("inspect_api")
    with api(settings, name) as (client, handle):
        current, bundle, http = inspect_http(settings, engine, selected, records, client, query_id)
        browser_report = (
            settings.data_dir / "verification" / f"17-browser-{name}-{uuid4().hex}.json"
        )
        record = {
            "query_id": query_id,
            "case": name,
            "stage": "api_verified",
            "snapshot": current,
            "bundle": bundle,
            "http": http,
            "browser_report": str(browser_report),
            "api_identity": handle["identity"],
        }
        saved["inspections"][query_id] = record
        saved.setdefault("inspection_attempts", []).append(record)
        write_json(destination, saved)
        stage("inspect_browser")
        budget_before = BudgetLedger(engine).snapshot()
        browser(
            settings,
            str(client.base_url),
            query_id,
            name if name in CASES else "inspect",
            browser_report,
            handle,
        )
        assert snapshot(settings, engine, selected.scope, query_id) == current
        assert BudgetLedger(engine).snapshot() == budget_before
        record["browser"] = json.loads(browser_report.read_text("utf-8"))
        stage("inspect_execution_evidence")
        record["execution"] = verify_execution(
            settings, engine, selected.scope, query_id, current, CASES.get(name)
        )
        record["facts"] = verify_chart_facts(name, current, bundle, proof)
        record["stage"] = "verified"
        write_json(destination, saved)
        return record


def live_case(settings, engine, selected, records, saved, destination, name, proof):
    stage("live_pre_admission")
    assert_no_other_active(engine)
    _, previous = all_ledgers(engine, saved)
    definition = CASES[name]
    if len(previous) + definition["ceiling"] > CEILING:
        raise RuntimeError("lesson17_call_budget_would_be_exceeded")
    if any(row["stage"] != "verified" for row in saved["attempts"]):
        raise RuntimeError("incomplete_paid_attempt_requires_readonly_investigation")
    record = {
        "case": name,
        "stage": "started",
        "started_at": datetime.now(UTC).isoformat(),
        "principal": selected.scope.principal_id,
        "admission_ceiling": definition["ceiling"],
    }
    saved["attempts"].append(record)
    write_json(destination, saved)
    try:
        with api(settings, name + "-admit") as (client, handle):
            stage("live_admission")
            body = {
                "question": definition["question"],
                "reference_date": "2026-10-26",
                "limits": {
                    "max_model_calls": definition["ceiling"],
                    "max_steps": 1 if name == "comparison" else 2,
                    "max_tool_calls": definition["tools"],
                },
            }
            key = str(uuid4())
            record.update(body=body, idempotency_key=key, api_identity=handle["identity"])
            write_json(destination, saved)
            response = client.post(
                ENDPOINT,
                json=body,
                headers={
                    "Authorization": "Bearer " + selected.token.get_secret_value(),
                    "Idempotency-Key": key,
                },
            )
            record["admission_http_status"] = response.status_code
            if response.status_code == 202:
                record.update(
                    query_id=response.json()["query_id"], accepted=response.json(), stage="admitted"
                )
            write_json(destination, saved)
            assert response.status_code == 202
            assert_no_other_active(engine, record["query_id"])
            stage("live_ordinary_worker")
            with owned(settings, "ordinary-worker", name) as worker:
                record.update(worker_identity=worker["identity"], ordinary_cli=True)
                write_json(destination, saved)
                wait_completed(engine, record["query_id"], worker["process"])
            stage("live_task_evidence_capture")
            record.update(
                stage="task_completed",
                snapshot=snapshot(settings, engine, selected.scope, record["query_id"]),
            )
            write_json(destination, saved)
        inspection = inspect_one(
            settings, engine, selected, records, saved, destination, record["query_id"], name, proof
        )
        record.update(stage="verified", inspection_query_id=inspection["query_id"])
        saved["cases"][name] = record["query_id"]
        write_json(destination, saved)
    except BaseException as error:
        record["error_type"] = type(error).__name__
        if record.get("query_id"):
            try:
                record["snapshot"] = snapshot(settings, engine, selected.scope, record["query_id"])
            except Exception as capture_error:
                record["capture_error_type"] = type(capture_error).__name__
        write_json(destination, saved)
        raise


def run(arguments):
    stage("read_settings")
    settings = Settings()
    destination = settings.data_dir / "verification/17-live-cases.json"
    saved = (
        json.loads(destination.read_text("utf-8"))
        if destination.exists()
        else {
            "cases": {},
            "attempts": [],
            "inspections": {},
            "course_model_call_ceiling": CEILING,
            "real_provider_calls": True,
            "chart_file_exports": False,
        }
    )
    records = {row.scope.principal_id: row for row in load_access(settings.semantic_access_file)}
    selected = records["local-reference"]
    engine = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    try:
        stage("verify_business_baseline")
        for connection_engine in (engine, reader):
            with connection_engine.connect() as connection:
                assert (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    == "datapilot"
                )
        with reader.connect() as connection:
            baseline = verify_rows(connection, dataset)
        assert sum(baseline.values()) == 10256
        assert saved.get("business_baseline", baseline) == baseline
        saved["business_baseline"] = baseline
        stage("source_sql_proof")
        proof = source_proof(reader, selected.scope)
        assert saved.get("source_sql_proof", proof) == proof
        saved["source_sql_proof"] = proof
        write_json(destination, saved)
        if arguments.inspect:
            identifier = str(UUID(arguments.inspect))
            name = next(
                (row["case"] for row in saved["attempts"] if row.get("query_id") == identifier),
                "normal" if identifier == NORMAL else "inspect",
            )
            inspect_one(
                settings, engine, selected, records, saved, destination, identifier, name, proof
            )
        if arguments.live:
            if not (settings.queue_enabled and settings.model_enabled):
                raise RuntimeError("live_acceptance_requires_queue_and_model")
            normal_browser = saved["inspections"].get(NORMAL, {}).get("browser", {})
            if not (
                normal_browser.get("status") == "passed"
                and normal_browser.get("charts_fit_visible_width") is True
            ):
                raise RuntimeError("paid_acceptance_requires_responsive_existing_task_inspection")
            for name in (arguments.case,) if arguments.case else CASES:
                if name not in saved["cases"]:
                    live_case(settings, engine, selected, records, saved, destination, name, proof)
        checks = {}
        stage("readonly_revalidate_saved_evidence")
        for identifier, record in saved["inspections"].items():
            if record["stage"] not in {"verified", "api_verified"}:
                continue
            browser_path = Path(record["browser_report"])
            if not browser_path.exists():
                continue
            browser_proof = json.loads(browser_path.read_text("utf-8"))
            if record["stage"] != "verified" and browser_proof.get("status") != "passed":
                continue
            current = snapshot(settings, engine, selected.scope, identifier)
            assert current == record["snapshot"]
            bundle = rebuild(current, selected.scope)
            assert bundle == record["bundle"] and digest(bundle) == record["http"]["bundle_sha256"]
            assert browser_proof == record.get("browser", browser_proof)
            assert browser_proof["status"] == "passed"
            assert browser_proof["query_id"] == identifier
            assert browser_proof["charts_fit_visible_width"] is True
            assert [row["width"] for row in browser_proof["layouts"]] == [1440, 390, 320]
            for layout in browser_proof["layouts"]:
                assert layout["overflow"] is False and layout["minimum_svg_font_px"] >= 12
                screenshot = Path(layout["screenshot"])
                assert screenshot.resolve().is_relative_to(
                    (settings.data_dir / "verification").resolve()
                )
                assert (
                    hashlib.sha256(screenshot.read_bytes()).hexdigest()
                    == layout["screenshot_sha256"]
                )
                assert len(layout["chart_geometry"]) == len(bundle["charts"])
                assert all(
                    geometry.get("status") in {"empty", "unavailable"}
                    or (
                        geometry["marks_fully_visible"] is True
                        and geometry["zero_fully_visible"] is True
                        and geometry["geometry_matches_source"] is True
                        and geometry["selection_preserved"] is True
                    )
                    for geometry in layout["chart_geometry"]
                )
            checks[record["case"]] = {
                "execution": verify_execution(
                    settings, engine, selected.scope, identifier, current, CASES.get(record["case"])
                ),
                "facts": verify_chart_facts(record["case"], current, bundle, proof),
                "http": record["http"],
                "browser": browser_proof,
                "pure_rebuild_sha256": digest(bundle),
            }
            if record["stage"] != "verified":
                record.update(
                    previous_stage=record["stage"],
                    stage="verified",
                    readonly_inspection_adopted=True,
                    browser=browser_proof,
                    execution=checks[record["case"]]["execution"],
                    facts=checks[record["case"]]["facts"],
                )
        # A corrected GET/browser inspection can complete an already paid task;
        # it never submits, resumes or executes that task again.
        for row in saved["attempts"]:
            if (
                row.get("query_id") in saved["inspections"]
                and saved["inspections"][row["query_id"]]["stage"] == "verified"
            ):
                row.update(stage="verified", readonly_inspection_adopted=True)
                saved["cases"][row["case"]] = row["query_id"]
            if row.get("query_id"):
                job = JobStore(engine).get(row["query_id"], selected.scope)
                assert job["idem_sha256"] == digest(row["idempotency_key"])
                assert job["request_sha256"] == digest(TaskInput.model_validate(row["body"]))
        ledgers, calls = all_ledgers(engine, saved)
        assert len(calls) <= CEILING
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == baseline
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "readonly_revalidation": arguments.resume,
            "all_cases_verified": {"normal", *CASES}.issubset(checks)
            and all(row["stage"] == "verified" for row in saved["attempts"]),
            "cases": checks,
            "source_sql_proof": proof,
            "business_rows_unchanged": baseline,
            "course_model_calls": len(calls),
            "course_cost_micro_cny": sum(row["actual_micro"] or 0 for row in calls.values()),
            "course_model_call_ledger": list(calls.values()),
            "attempt_job_ledgers": ledgers,
            "unsettled_model_call_ids": [
                row["call_id"] for row in calls.values() if row["state"] != "settled"
            ],
            "unfinished_attempts": [
                {"case": row["case"], "query_id": row.get("query_id"), "stage": row["stage"]}
                for row in saved["attempts"]
                if row["stage"] != "verified"
            ],
            "chart_file_exports": False,
            "artifact_index_created": False,
            "verification_json_and_screenshots_only": True,
            "inspection_attempt_reports": [
                row["browser_report"] for row in saved.get("inspection_attempts", [])
            ],
        }
        report_path = settings.data_dir / "verification/17-charts-verification.json"
        write_json(destination, saved)
        write_json(report_path, report)
        print(
            json.dumps(
                {
                    "status": "passed" if report["all_cases_verified"] else "partial",
                    "all_cases_verified": report["all_cases_verified"],
                    "cases": list(checks),
                    "course_model_calls": len(calls),
                    "report": str(report_path),
                }
            ),
            flush=True,
        )
    finally:
        engine.dispose()
        reader.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--live", action="store_true")
    modes.add_argument("--resume", action="store_true")
    modes.add_argument("--inspect", metavar="QUERY_UUID")
    parser.add_argument("--case", choices=tuple(CASES))
    try:
        run(parser.parse_args())
    except Exception as error:
        print(
            json.dumps(
                {"status": "failed", "error_type": type(error).__name__, "error_stage": SAFE_STAGE}
            ),
            flush=True,
        )
        raise SystemExit(1) from None

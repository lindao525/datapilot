"""Lesson 16 real browser / independent API / Worker acceptance.

--live explicitly permits the saved real-model cases (expected six calls, hard
acceptance ceiling ten across every saved attempt). No failed paid admission is
automatically retried. --resume only reads SQL, private configuration and saved
evidence: it starts no process, HTTP, model, graph or Redis operation.
--retire-zero-cost-case queued_cancel explicitly cancels only an exactly bound,
saved failed admission proven to have no operation/attempt/cost. Its original UI
flow remains failed; a later zero-cost trial is a separate saved attempt.
"""

import argparse
import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
from verify_stage14 import ledger_snapshot, model_ids, write_json
from verify_stage15 import assert_no_other_active, await_file, child_environment, dispatch_snapshot

from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.journal import CallJournal
from datapilot.model.contracts import cost_micro
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.recovery.store import JobStore
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest
from datapilot.tasks.service import TaskService

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/interaction_demo_worker.py"
BROWSER = ROOT / "scripts/verify_workbench16.mjs"
ENDPOINT = "/api/v1/tasks"
SINGLE = (
    "查询2026年9月按渠道分组的净销售额。仅执行一个查询步骤，"
    "展示各渠道净销售额与合计事实，不推断因果。"
)
CASES = {"normal": 2, "clarification": 3, "queued_cancel": 0, "active_cancel": 1}
CEILING = 10
FINISHED_ATTEMPT_STAGES = frozenset({"verified", "retired_zero_cost"})


def identity(process, control, cli):
    actual = await_file(control / ("identity.json" if cli else "startup.json"), process)
    if (
        type(actual.get("pid")) is not int
        or actual["pid"] <= 0
        or type(actual.get("parent_pid")) is not int
        or actual["parent_pid"] <= 0
        or not (actual["pid"] == process.pid or actual["parent_pid"] == process.pid)
    ):
        raise RuntimeError("owned_process_identity_mismatch")
    if cli:
        assert "datapilot.tasks.cli" in process.args
        assert str(control / "identity.json") in process.args
    else:
        assert actual["control"] == control.name
        assert str(HELPER) in process.args and str(control) in process.args
    return {**actual, "launcher_pid": process.pid}


@contextmanager
def owned_process(settings, role, label, *, query_id=None):
    control = settings.data_dir / "verification" / f"16-process-{label}-{uuid4().hex}"
    control.mkdir(parents=True)
    cli, port = role == "ordinary-worker", None
    if role == "api":
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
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
        command = [sys.executable, str(HELPER), "--role", role, "--control-dir", str(control)]
        if port:
            command += ["--port", str(port)]
        if role == "worker-soft-pause":
            command += ["--query-id", str(UUID(query_id)), "--allow-real-model-soft-pause"]
    with (settings.data_dir / "verification/16-processes.log").open("a", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=child_environment(settings),
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        handle = {"process": process, "control": control, "port": port, "cli": cli}
        try:
            handle["identity"] = identity(process, control, cli)
            write_json(control / "verified-startup.json", handle["identity"])
            yield handle
        finally:
            if process.poll() is None:
                # A paused operation must return normally before the owned worker
                # drains. A timeout deliberately has no hard-kill fallback.
                (control / "release").write_text("release\n", encoding="ascii")
                (control / "stop").write_text("stop\n", encoding="ascii")
                try:
                    process.wait(timeout=65)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("owned_process_graceful_drain_timeout") from None


@contextmanager
def api(settings, label):
    with owned_process(settings, "api", label) as handle:
        with httpx2.Client(
            base_url=f"http://127.0.0.1:{handle['port']}", timeout=30, trust_env=False
        ) as client:
            until = time.monotonic() + 40
            while time.monotonic() < until:
                if handle["process"].poll() is not None:
                    raise RuntimeError("owned_api_startup_failed")
                try:
                    if client.get("/health/ready").status_code == 200:
                        break
                except httpx2.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("owned_api_readiness_timeout")
            yield client, handle


def status(settings, engine, scope, query_id):
    # TaskService.status only reads TaskReader snapshots and decrypts saved input.
    return asyncio.run(TaskService(settings, engine).status(query_id, scope))


def wait_finished(engine, query_id, process, *, expected, timeout=250):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        snapshot = ledger_snapshot(engine, query_id)
        if snapshot["job"]["status"] == expected:
            if dispatch_snapshot(engine, query_id)[-1]["status"] == "done":
                return
        if process.poll() is not None:
            raise RuntimeError("owned_worker_exited_early")
        time.sleep(0.1)
    raise RuntimeError("task_terminal_timeout")


def browser(settings, base_url, mode, destination):
    binary = os.environ.get(
        "DATAPILOT_NODE_BINARY",
        "C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe",
    )
    environment = child_environment(settings)
    environment.update(
        DATAPILOT_BROWSER_PRINCIPAL="local-reference",
        PLAYWRIGHT_BROWSERS_PATH=str(settings.data_dir / "cache/ms-playwright"),
    )
    completed = subprocess.run(
        [
            binary,
            str(BROWSER),
            "--base-url",
            base_url,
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
        timeout=600,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    # Never echo raw browser errors, request headers or a dependency traceback.
    if completed.returncode != 0:
        raise RuntimeError("browser_acceptance_failed_see_saved_safe_report")


def collect_browser(record):
    path = Path(record["browser_report"])
    if not path.exists():
        return
    proof = json.loads(path.read_text("utf-8"))
    record["browser"] = proof
    tasks = record.setdefault("tasks", [])
    known = {row["query_id"] for row in tasks}
    for item in proof.get("submissions", []):
        wrapper = item.get("wrapper", {})
        query_id = wrapper.get("query_id")
        if query_id and query_id not in known and item["http_status"] in (200, 202):
            tasks.append(
                {
                    "query_id": query_id,
                    "body": item["body"],
                    "path": item["path"],
                    "idempotency_key": item["idempotency_key"],
                    "initial_http_status": item["http_status"],
                    "accepted": wrapper,
                }
            )
            known.add(query_id)


def capture(settings, engine, scope, record):
    for task in record.get("tasks", []):
        query_id = task["query_id"]
        task["completed"] = status(settings, engine, scope, query_id)
        task["completed_ledger"] = ledger_snapshot(engine, query_id)
        task["completed_dispatches"] = dispatch_snapshot(engine, query_id)


def verify_task(settings, engine, scope, task, expected_models, expected_tools, outcome):
    identifier, wrapper = task["query_id"], task["completed"]
    snapshot = ledger_snapshot(engine, identifier)
    assert wrapper == status(settings, engine, scope, identifier)
    assert snapshot == task["completed_ledger"]
    assert dispatch_snapshot(engine, identifier) == task["completed_dispatches"]
    assert wrapper["result"]["status"] == outcome
    assert wrapper["status"] == ("completed" if outcome == "clarification_required" else outcome)
    assert task["completed_dispatches"][-1]["status"] == "done"
    assert len(snapshot["model_calls"]) == expected_models
    assert snapshot["job"]["model_count"] == expected_models
    assert snapshot["job"]["tool_count"] == expected_tools
    assert snapshot["job"]["reserved_micro"] == wrapper["budget"]["reserved_micro_cny"] == 0
    assert len(snapshot["operations"]) == expected_models + expected_tools
    assert all(row["status"] == "succeeded" for row in snapshot["operations"])
    assert len({row["op_key"] for row in snapshot["operations"]}) == len(snapshot["operations"])
    history = QueryJournal(engine).read(identifier, scope)
    assert history["status"] == outcome and history["result"] == wrapper["result"]
    assert sum(event["stage"] == "finished" for event in history["events"]) == 1
    job = JobStore(engine).get(identifier, scope)
    assert (
        job is not None
        and JobStore(engine).get(identifier, scope.model_copy(update={"principal_id": "unrelated"}))
        is None
    )
    if task.get("idempotency_key"):
        assert job["idem_sha256"] == digest(str(UUID(task["idempotency_key"])))
    if task["path"] == ENDPOINT:
        assert job["request_sha256"] == digest(TaskInput.model_validate(task["body"]))
    cost = 0
    for row in snapshot["model_calls"]:
        assert row["state"] == "settled" and row["code"] == "ok"
        assert row["scope_sha256"] == digest(scope) and row["principal_id"] == scope.principal_id
        assert row["actual_micro"] == cost_micro(row["input_tokens"], row["output_tokens"])
        cost += row["actual_micro"]
        receipts = [r for r in snapshot["receipts"] if r["model_call_id"] == row["call_id"]]
        assert len(receipts) == 1 and receipts[0]["actual_micro"] == row["actual_micro"]
    assert cost == snapshot["job"]["cost_micro"] == wrapper["budget"]["known_cost_micro_cny"]
    evidence = wrapper["result"].get("evidence", {})
    calls = evidence.get("tool_calls", [])
    assert len(calls) == expected_tools
    assert [call["tool"] for call in calls] == ["plan_metrics", "query_metrics"] * (
        expected_tools // 2
    )
    if expected_models:
        assert evidence["workflow"]["checkpointed"] is True
        assert {row["model_call_id"] for row in evidence["model_calls"]} == model_ids(snapshot)
    server_ids = set()
    for call in calls:
        rows = CallJournal(engine).read(call["client_call_id"], scope)
        assert len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"}
        final = next(row for row in rows if row["phase"] == "finished")
        assert final["code"] == "ok" and final["attempt"] == 1
        assert final["tool"] == call["tool"]
        assert str(final["server_call_id"]) == call["server_call_id"]
        server_ids.add(call["server_call_id"])
    audits = {identifier: [] for identifier in server_ids}
    for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
        for line in path.read_text("utf-8").splitlines():
            event = json.loads(line)
            if event["call_id"] in server_ids:
                audits[event["call_id"]].append(event)
    assert all(
        len(events) == 2
        and [row["event"] for row in events] == ["started", "finished"]
        and events[-1]["code"] == "ok"
        for events in audits.values()
    )
    if outcome == "completed":
        result = wrapper["result"]
        assert result["answer"]["is_synthetic"] is True
        sections = result["answer"]["sections"]
        assert len(sections) == 1
        answer = sections[0]["answer"]
        assert answer["totals"]["net_sales"]["value"] == 25000
        assert {
            row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
            for row in answer["table"]["rows"]
        } == {"mall": 8000, "online": 25000, "store": -8000}
    if outcome == "cancelled":
        assert wrapper["cancellation"]["state"] == "confirmed"
        assert "answer" not in wrapper["result"]
    return {
        "query_id": identifier,
        "job_status": wrapper["status"],
        "result_status": outcome,
        "model_calls": expected_models,
        "tool_calls": expected_tools,
        "cost_micro_cny": cost,
        "mcp_audit_pairs": len(server_ids),
    }


def verify_case(settings, engine, scope, record):
    name, tasks = record["case"], record["tasks"]
    if name == "clarification":
        assert len(tasks) == 2
        parent, child = tasks
        checks = [
            verify_task(settings, engine, scope, parent, 1, 0, "clarification_required"),
            verify_task(settings, engine, scope, child, 2, 2, "completed"),
        ]
        assert child["completed"]["parent_query_id"] == parent["query_id"]
        assert parent["query_id"] != child["query_id"]
        assert record["browser"]["parent_before"] == parent["completed"]
        # The child body is reconstructed by the API, preserving the original
        # request defaults and adding only the bounded clarification text.
        parent_body = TaskInput.model_validate(parent["body"])
        combined = parent_body.model_copy(
            update={
                "question": f"原问题：{parent_body.question}\n补充说明：{child['body']['answer']}"
            }
        )
        assert JobStore(engine).get(child["query_id"], scope)["request_sha256"] == digest(combined)
    else:
        assert len(tasks) == 1
        checks = [
            verify_task(
                settings,
                engine,
                scope,
                tasks[0],
                CASES[name],
                2 if name == "normal" else 0,
                "completed" if name == "normal" else "cancelled",
            )
        ]
    if name in {"normal", "clarification", "queued_cancel"}:
        proof = record["browser"]
        assert proof["status"] == "passed" and proof["playwright_version"] == "1.62.1"
        assert proof["transport_cut"] and proof["resume_last_event_id"] and proof["timeline_unique"]
        assert proof["xss_text_probe"] and proof["disconnect_clears_workspace"] and proof["csp"]
        assert proof["page_error_count"] == proof["console_error_count"] == 0
        assert proof["external_requests_blocked"] == 0
        assert all(not row["overflow"] and row["token_empty"] for row in proof["layouts"])
        if name == "queued_cancel":
            lost = proof["lost_post"]
            creations = [row for row in proof["submissions"] if row["path"] == ENDPOINT]
            assert len(creations) == 2
            assert lost["response_lost"] and lost["http_status"] == 202
            assert proof["network_error_visible"] and proof["expected_transport_failure_count"] == 1
            assert proof["expected_console_transport_error_count"] in (0, 1)
            assert proof["lost_reply_recovered"] == {
                "same_idempotency_key": True,
                "same_query_id": True,
                "same_body": True,
                "creation_requests": 2,
                "distinct_query_ids": 1,
                "history_rows": 1,
            }
            assert {row["wrapper"]["query_id"] for row in creations} == {tasks[0]["query_id"]}
            assert {row["idempotency_key"] for row in creations} == {tasks[0]["idempotency_key"]}
            assert creations[0]["body"] == creations[1]["body"] == tasks[0]["body"]
            assert record["worker_started"] is False
    if name == "active_cancel":
        task = tasks[0]
        assert record["cancel_http_status"] == 202
        assert record["requested"]["cancellation"]["state"] == "requested"
        assert record["paused_ledger"]["job"]["tool_count"] == 0
        assert len(record["paused_ledger"]["model_calls"]) == 1
        assert record["paused_ledger"]["model_calls"][0]["state"] == "settled"
        assert record["pause_marker"]["model_call_id"] in model_ids(task["completed_ledger"])
        assert record["pause_marker"]["query_id"] == task["query_id"]
        assert record["soft_release"] and record["hard_kill_performed"] is False
    return checks


def known_ledgers(engine, saved):
    ledgers, calls = {}, {}
    for record in saved["attempts"]:
        if record.get("browser_report"):
            collect_browser(record)
        for task in record.get("tasks", []):
            identifier = task["query_id"]
            ledger = ledger_snapshot(engine, identifier)
            ledgers[identifier] = ledger
            calls.update({row["call_id"]: row for row in ledger["model_calls"]})
    return ledgers, calls


def zero_cost_owner(settings, engine, scope, record):
    """Only this exact saved failed admission can enter explicit retirement."""
    assert record["case"] == "queued_cancel" and record["stage"] != "verified"
    assert record["browser"]["status"] == "failed"
    assert len(record["tasks"]) == 1
    task = record["tasks"][0]
    lost = record["browser"]["lost_post"]
    assert lost["response_lost"] is True and lost["http_status"] == 202
    assert lost["wrapper"]["query_id"] == task["query_id"]
    assert lost["idempotency_key"] == task["idempotency_key"]
    assert lost["body"] == task["body"] and lost["path"] == task["path"] == ENDPOINT
    job = JobStore(engine).get(task["query_id"], scope)
    assert job is not None
    assert job["principal_id"] == scope.principal_id and job["org_id"] == scope.org_id
    assert job["scope_sha256"] == digest(scope)
    assert job["idem_sha256"] == digest(str(UUID(task["idempotency_key"])))
    assert job["request_sha256"] == digest(TaskInput.model_validate(task["body"]))
    wrapper = status(settings, engine, scope, task["query_id"])
    assert wrapper["question"] == task["body"]["question"]
    assert wrapper["reference_date"] == task["body"]["reference_date"]
    ledger = ledger_snapshot(engine, task["query_id"])
    assert not any(ledger[field] for field in ("operations", "receipts", "model_calls", "attempts"))
    assert ledger["checkpoint_count"] == 0
    assert all(
        ledger["job"][field] == 0
        for field in ("model_count", "tool_count", "cost_micro", "reserved_micro")
    )
    deliveries = dispatch_snapshot(engine, task["query_id"])
    assert len(deliveries) == 1 and deliveries[0]["delivery_count"] == 0
    return task, ledger, deliveries


def verify_retired(settings, engine, scope, record):
    task, ledger, _ = zero_cost_owner(settings, engine, scope, record)
    retirement = record["retirement"]
    assert record["stage"] == "retired_zero_cost"
    assert retirement["original_flow_verified"] is False
    assert retirement["model_calls_sent"] == 0 and retirement["graph_executed"] is False
    assert retirement["reason_code"] == "browser_network_error_notice_expectation_outdated"
    original = retirement["before_ledger"]
    assert original["job"]["status"] == "ready"
    assert not any(
        original[field] for field in ("operations", "receipts", "attempts", "model_calls")
    )
    assert original["checkpoint_count"] == 0
    assert all(
        original["job"][field] == 0
        for field in ("model_count", "tool_count", "cost_micro", "reserved_micro")
    )
    assert len(retirement["before_dispatches"]) == 1
    original_dispatch = retirement["before_dispatches"][0]
    assert original_dispatch["status"] == "pending"
    assert original_dispatch["delivery_count"] == original_dispatch["publish_count"] == 0
    assert original_dispatch["query_id"] == task["query_id"]
    assert retirement["after_dispatches"] == task["completed_dispatches"]
    source = Path(record["browser_report"])
    assert source.resolve().is_relative_to((settings.data_dir / "verification").resolve())
    assert hashlib.sha256(source.read_bytes()).hexdigest() == retirement["browser_report_sha256"]
    assert ledger == retirement["after_ledger"]
    return verify_task(settings, engine, scope, task, 0, 0, "cancelled")


def retire_zero_cost(settings, engine, records, saved, destination, name):
    """Explicitly cancel a failed, proven zero-cost UI admission; never execute it."""
    candidates = [
        row
        for row in saved["attempts"]
        if row["case"] == name and row["stage"] not in FINISHED_ATTEMPT_STAGES
    ]
    if len(candidates) != 1:
        raise RuntimeError("retirement_requires_exactly_one_failed_zero_cost_attempt")
    record = candidates[0]
    collect_browser(record)
    scope = records[record["principal"]].scope
    task, before, deliveries = zero_cost_owner(settings, engine, scope, record)
    if "retirement" not in record:
        assert before["job"]["status"] == "ready"
        assert deliveries[0]["status"] == "pending" and deliveries[0]["publish_count"] == 0
        source = Path(record["browser_report"])
        assert source.resolve().is_relative_to((settings.data_dir / "verification").resolve())
        record["retirement"] = {
            "requested_at": datetime.now(UTC).isoformat(),
            "reason_code": "browser_network_error_notice_expectation_outdated",
            "original_flow_verified": False,
            "model_calls_sent": 0,
            "graph_executed": False,
            "before_ledger": before,
            "before_dispatches": deliveries,
            "before_task": task["completed"],
            "browser_report_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        }
        write_json(destination, saved)
    else:
        assert before["job"]["status"] in {"ready", "cancelled"}
    # This calls only the platform cancellation transaction. No HTTP client,
    # Redis, graph, Worker, supplier call or task resume is involved.
    result = asyncio.run(TaskService(settings, engine).cancel(task["query_id"], scope))
    assert result["status"] == "cancelled" and result["cancellation"]["state"] == "confirmed"
    capture(settings, engine, scope, record)
    record["retirement"].update(
        confirmed_at=datetime.now(UTC).isoformat(),
        after_ledger=task["completed_ledger"],
        after_dispatches=task["completed_dispatches"],
    )
    record["stage"] = "retired_zero_cost"
    record["retirement"]["checks"] = verify_retired(settings, engine, scope, record)
    write_json(destination, saved)
    print(
        json.dumps(
            {
                "status": "retired_zero_cost",
                "case": name,
                "query_id": task["query_id"],
                "original_flow_verified": False,
                "model_calls": 0,
            }
        ),
        flush=True,
    )


def live_case(settings, engine, selected, name, saved, destination):
    assert_no_other_active(engine)
    _, previous = known_ledgers(engine, saved)
    if len(previous) + CASES[name] > CEILING:
        raise RuntimeError("lesson16_call_budget_would_be_exceeded")
    record = {
        "case": name,
        "stage": "started",
        "principal": selected.scope.principal_id,
        "started_at": datetime.now(UTC).isoformat(),
        "tasks": [],
        "hard_kill_performed": False,
    }
    saved["attempts"].append(record)

    def save():
        write_json(destination, saved)

    save()
    try:
        with api(settings, name) as (client, api_handle):
            record["api"] = api_handle["identity"]
            if name == "active_cancel":
                body = {
                    "question": SINGLE,
                    "reference_date": "2026-10-23",
                    "limits": {"max_model_calls": 1},
                }
                key = str(uuid4())
                auth = {"Authorization": "Bearer " + selected.token.get_secret_value()}
                response = client.post(
                    ENDPOINT, json=body, headers={**auth, "Idempotency-Key": key}
                )
                assert response.status_code == 202
                task = {
                    "query_id": response.json()["query_id"],
                    "body": body,
                    "path": ENDPOINT,
                    "idempotency_key": key,
                    "accepted": response.json(),
                    "initial_http_status": 202,
                }
                record["tasks"].append(task)
                save()
                with owned_process(
                    settings, "worker-soft-pause", name, query_id=task["query_id"]
                ) as worker:
                    record["worker"] = worker["identity"]
                    marker = await_file(
                        worker["control"] / "pause-marker.json", worker["process"], 150
                    )
                    assert all(
                        marker[key] == worker["identity"][key]
                        for key in ("pid", "parent_pid", "control")
                    )
                    record["pause_marker"] = marker
                    record["paused_ledger"] = ledger_snapshot(engine, task["query_id"])
                    save()
                    response = client.post(
                        f"{ENDPOINT}/{task['query_id']}/cancel", json={}, headers=auth
                    )
                    record["cancel_http_status"], record["requested"] = (
                        response.status_code,
                        response.json(),
                    )
                    save()
                    assert response.status_code == 202
                    (worker["control"] / "release").write_text("release\n", encoding="ascii")
                    record["soft_release"] = True
                    wait_finished(engine, task["query_id"], worker["process"], expected="cancelled")
            else:
                report_path = (
                    settings.data_dir / "verification" / f"16-browser-{name}-{uuid4().hex}.json"
                )
                record["browser_report"] = str(report_path)
                save()
                mode = {
                    "normal": "normal",
                    "clarification": "clarify",
                    "queued_cancel": "queued-cancel",
                }[name]
                if name == "queued_cancel":
                    browser(settings, str(client.base_url), mode, report_path)
                    record["worker_started"] = False
                else:
                    with owned_process(settings, "ordinary-worker", name) as worker:
                        record["worker"], record["ordinary_cli"] = worker["identity"], True
                        assert record["worker"]["pid"] != record["api"]["pid"]
                        browser(settings, str(client.base_url), mode, report_path)
                collect_browser(record)
        capture(settings, engine, selected.scope, record)
        save()
        record["checks"] = verify_case(settings, engine, selected.scope, record)
        record["stage"] = "verified"
        saved["cases"][name] = record
        save()
        print(
            json.dumps({"case": name, "status": "verified", "tasks": record["checks"]}), flush=True
        )
    except BaseException as error:
        record["error_type"] = type(error).__name__
        try:
            if record.get("browser_report"):
                collect_browser(record)
            if record.get("tasks"):
                capture(settings, engine, selected.scope, record)
        except Exception as capture_error:
            record["capture_error_type"] = type(capture_error).__name__
        finally:
            save()
        raise


def run(arguments):
    settings = Settings()
    if not (settings.queue_enabled and settings.database_enabled and settings.model_enabled):
        raise ValueError("lesson16 requires configured queue, platform database and model")
    destination = settings.data_dir / "verification/16-live-cases.json"
    saved = (
        json.loads(destination.read_text("utf-8"))
        if destination.exists()
        else {
            "cases": {},
            "attempts": [],
            "real_provider_calls": True,
            "main_database_fault_kill_performed": False,
        }
    )
    if arguments.resume and not saved["attempts"]:
        raise RuntimeError("no_saved_lesson16_evidence")
    records = {row.scope.principal_id: row for row in load_access(settings.semantic_access_file)}
    selected = records["local-reference"]
    engine = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    directory = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
    dataset, _ = load_bundle(directory)
    try:
        for candidate in (engine, reader):
            with candidate.connect() as connection:
                assert (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    == "datapilot"
                )
        with reader.connect() as connection:
            baseline = verify_rows(connection, dataset)
        assert saved.get("business_baseline", baseline) == baseline
        saved["business_baseline"] = baseline
        if arguments.retire_zero_cost_case:
            if arguments.case:
                raise ValueError("retirement uses its own explicit case argument")
            retire_zero_cost(
                settings, engine, records, saved, destination, arguments.retire_zero_cost_case
            )
        # Read-only adoption only repairs the local index when a full saved case
        # already satisfies every assertion. It never submits or resumes a task.
        for record in saved["attempts"]:
            if record["stage"] in FINISHED_ATTEMPT_STAGES:
                continue
            if not record.get("tasks") or any(
                not task.get("completed", {}).get("result") for task in record.get("tasks", [])
            ):
                continue
            try:
                checks = verify_case(settings, engine, records[record["principal"]].scope, record)
            except (KeyError, AssertionError):
                continue
            record.update(stage="verified", checks=checks, read_only_adoption=True)
            saved["cases"][record["case"]] = record
            write_json(destination, saved)
        if arguments.live:
            if any(record["stage"] not in FINISHED_ATTEMPT_STAGES for record in saved["attempts"]):
                raise RuntimeError("incomplete_paid_attempt_requires_readonly_investigation")
            for name in (arguments.case,) if arguments.case else CASES:
                if name not in saved["cases"]:
                    live_case(settings, engine, selected, name, saved, destination)
        manifest_sha = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
        checks = {}
        retired = []
        for record in saved["attempts"]:
            if record["stage"] == "retired_zero_cost":
                retired.append(
                    {
                        "case": record["case"],
                        "original_flow_verified": False,
                        "reason_code": record["retirement"]["reason_code"],
                        "checks": verify_retired(
                            settings, engine, records[record["principal"]].scope, record
                        ),
                    }
                )
        for name, record in saved["cases"].items():
            checks[name] = verify_case(settings, engine, records[record["principal"]].scope, record)
            for task in record["tasks"]:
                batch = task["completed"]["result"].get("evidence", {}).get("data_batch")
                if batch:
                    assert batch["manifest_sha256"] == manifest_sha
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == baseline
        ledgers, calls = known_ledgers(engine, saved)
        assert len(calls) <= CEILING
        cost = sum(row["actual_micro"] or 0 for row in calls.values())
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "readonly_revalidation": arguments.resume,
            "all_cases_verified": set(checks) == set(CASES)
            and all(row["stage"] in FINISHED_ATTEMPT_STAGES for row in saved["attempts"]),
            "cases": checks,
            "retired_zero_cost_attempts": retired,
            "admitted_task_count_including_retired": len(ledgers),
            "course_model_calls": len(calls),
            "course_cost_micro_cny": cost,
            "course_model_call_ledger": list(calls.values()),
            "unsettled_model_call_ids": [
                row["call_id"] for row in calls.values() if row["state"] != "settled"
            ],
            "attempt_job_ledgers": ledgers,
            "business_rows_unchanged": baseline,
            "real_provider_calls": True,
            "real_supplier_cost_micro_cny": cost,
            "main_database_fault_kill_performed": False,
            "active_cancel_boundary": "real model financial receipt saved; HTTP already returned",
            "fake_inflight_http_is_separate_test": True,
            "unfinished_attempts": [
                {
                    "case": row["case"],
                    "query_ids": [task["query_id"] for task in row.get("tasks", [])],
                }
                for row in saved["attempts"]
                if row["stage"] not in FINISHED_ATTEMPT_STAGES
            ],
        }
        report_path = settings.data_dir / "verification/16-workbench-verification.json"
        write_json(destination, saved)
        write_json(report_path, report)
        print(
            json.dumps(
                {
                    "status": "passed" if not report["unfinished_attempts"] else "incomplete",
                    "all_cases_verified": report["all_cases_verified"],
                    "cases": len(checks),
                    "course_model_calls": len(calls),
                    "course_cost_micro_cny": cost,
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
    modes.add_argument("--retire-zero-cost-case", choices=("queued_cancel",))
    parser.add_argument("--case", choices=tuple(CASES))
    try:
        run(parser.parse_args())
    except Exception as error:
        print(json.dumps({"status": "failed", "error_type": type(error).__name__}), flush=True)
        raise SystemExit(1) from None

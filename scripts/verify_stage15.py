"""Lesson 15 separate-process API / Redis / Worker acceptance.

--live explicitly performs paid calls for three cases, with at most 8 actual
calls across all saved lesson attempts. The final checkpoint-write-order case
admits only 2 calls and must finish in a single execution attempt.
--isolated-crash uses only datapilot_test, fake provider HTTP, real MCP and Redis.
--resume reads saved SQL/audit evidence only: no process, HTTP, Redis write or model.
Credentials remain in private files or child environments, never argv or reports.
"""

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
import sqlalchemy as sa
from pydantic import SecretStr
from recovery_demo_worker import FAKE_BEARER, FAKE_KEY
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from verify_stage14 import ledger_snapshot, model_ids, write_json

from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.journal import CallJournal
from datapilot.model.contracts import cost_micro
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.recovery.crypto import Vault
from datapilot.recovery.store import JobStore
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.models import TrustedScope
from datapilot.storage import initialize_storage
from datapilot.tasks.broker import StreamBroker
from datapilot.tasks.config import load_password
from datapilot.tasks.worker import RETRYABLE_CODES

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/task_demo_worker.py"
ENDPOINT = "/api/v1/tasks"
SINGLE = (
    "查询2026年9月按渠道分组的净销售额。仅执行一个查询步骤，"
    "展示各渠道净销售额与合计事实，不推断因果。"
)
LIVE_CASES = {
    "normal": {"question": SINGLE, "models": 2, "tools": 2, "ceiling": 3},
    "two_step_trend": {
        "question": (
            "先查询2026年8月净销售额，完成后再查询2026年9月净销售额。"
            "请使用两个有依赖的独立查询步骤，最后展示两期事实。"
        ),
        "models": 3,
        "tools": 4,
        "ceiling": 4,
    },
    "checkpoint_write_order": {
        "question": SINGLE,
        "models": 2,
        "tools": 2,
        "ceiling": 2,
        "single_attempt": True,
    },
}
ISOLATED_CASES = (
    "before_publish",
    "after_xadd",
    "model_receipt_saved",
    "redis_restart_persistence",
    "redis_stream_loss",
)


def normalized(value):
    return json.loads(json.dumps(value, default=str))


def dispatch_snapshot(engine, query_id):
    with engine.connect() as connection:
        return normalized(
            [
                dict(row)
                for row in connection.execute(
                    sa.select(task_dispatches)
                    .where(task_dispatches.c.query_id == UUID(query_id))
                    .order_by(task_dispatches.c.generation)
                ).mappings()
            ]
        )


def assert_no_other_active(engine, query_id=None):
    """An ordinary Worker may claim every ready row; isolate its paid scope."""
    statement = (
        sa.select(sa.func.count())
        .select_from(task_dispatches)
        .where(task_dispatches.c.status.in_(("pending", "published", "processing")))
    )
    if query_id is not None:
        statement = statement.where(task_dispatches.c.query_id != UUID(query_id))
    with engine.connect() as connection:
        if connection.scalar(statement) != 0:
            raise RuntimeError("acceptance_refuses_other_active_dispatches")


def child_environment(settings):
    result = {key: value for key, value in os.environ.items() if not key.startswith("DATAPILOT_")}
    result.update(
        PYTHONUTF8="1",
        PYTHONDONTWRITEBYTECODE="1",
        TEMP=str(settings.data_dir / "tmp"),
        TMP=str(settings.data_dir / "tmp"),
    )
    for field in (
        "data_dir",
        "database_enabled",
        "database_url",
        "analytics_database_url",
        "semantic_access_file",
        "model_enabled",
        "environment",
        "log_level",
        "queue_enabled",
        "redis_port",
    ):
        value = getattr(settings, field)
        if value is not None:
            result["DATAPILOT_" + field.upper()] = (
                value.get_secret_value() if hasattr(value, "get_secret_value") else str(value)
            )
    for field, default in (
        ("runtime_redis_port", 56381),
        ("governance_enabled", False),
        ("query_cache_enabled", False),
        ("query_cache_ttl_seconds", 60),
    ):
        result["DATAPILOT_" + field.upper()] = str(getattr(settings, field, default))
    return result


def await_file(path, process, seconds=40):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if path.exists():
            return json.loads(path.read_text("utf-8"))
        if process.poll() is not None:
            raise RuntimeError("owned_process_exited_before_marker")
        time.sleep(0.1)
    raise RuntimeError("owned_process_marker_timeout")


def identity(process, control, cli=False):
    name = "identity.json" if cli else "startup.json"
    actual = await_file(control / name, process)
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
def owned_process(settings, role, label, *, fake=False, crash_point=None):
    control = settings.data_dir / "verification" / f"15-process-{label}-{uuid4().hex}"
    control.mkdir(parents=True)
    cli = role == "ordinary-worker"
    port = None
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
        if fake:
            command.append("--fake-model")
        if crash_point:
            command += ["--crash-point", crash_point]
    log_path = settings.data_dir / "verification/15-processes.log"
    with log_path.open("a", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=child_environment(settings),
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        handle = {"process": process, "control": control, "cli": cli, "port": port}
        try:
            # Publish helper exits after one pass; its marker remains verifiable.
            if role == "publish":
                marker = await_file(control / "published.json", process)
                process.wait(timeout=30)
                assert process.returncode == 0
                handle["identity"] = {**marker, "launcher_pid": process.pid}
            else:
                handle["identity"] = identity(process, control, cli)
            write_json(control / "verified-startup.json", handle["identity"])
            yield handle
        finally:
            if process.poll() is None:
                (control / "stop").write_text("stop\n", encoding="ascii")
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    # No broad kill fallback: main database work must be allowed to drain.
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
                    raise RuntimeError("api_startup_failed")
                try:
                    if client.get("/health/ready").status_code == 200:
                        break
                except httpx2.HTTPError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("api_readiness_timeout")
            yield client, handle


def kill_owned_fake(settings, handle, marker):
    """Hard kill only this driver's still-owned isolated helper process tree."""
    from task_demo_worker import guard_isolated

    guard_isolated(settings)
    process, control = handle["process"], handle["control"]
    actual = identity(process, control)
    verified = json.loads((control / "verified-startup.json").read_text("utf-8"))
    if (
        actual != verified
        or process.poll() is not None
        or "--fake-model" not in process.args
        or any(marker.get(key) != actual[key] for key in ("pid", "parent_pid", "control"))
    ):
        raise RuntimeError("isolated_kill_identity_mismatch")
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    else:
        if os.getpgid(process.pid) != process.pid:
            raise RuntimeError("isolated_process_group_mismatch")
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=15)


def wait_completed(engine, query_id, process=None, timeout=230):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        snapshot = ledger_snapshot(engine, query_id)
        if snapshot["job"]["status"] == "completed":
            deliveries = dispatch_snapshot(engine, query_id)
            if deliveries[-1]["status"] == "done":
                return snapshot
        if snapshot["job"]["status"] in {
            "failed",
            "blocked",
            "cancelled",
            "unsupported",
            "clarification",
            "clarification_required",
        }:
            raise RuntimeError("task_finished_without_completed_result")
        if process is not None and process.poll() is not None:
            raise RuntimeError("worker_exited_before_completion")
        time.sleep(0.2)
    raise RuntimeError("task_completion_timeout")


async def duplicate_messages(settings, dispatch_id):
    async with StreamBroker(settings) as broker:
        return [await broker.publish(dispatch_id), await broker.publish(dispatch_id)]


def assert_pending(engine, record):
    snapshot = ledger_snapshot(engine, record["query_id"])
    deliveries = dispatch_snapshot(engine, record["query_id"])
    assert snapshot["job"]["status"] == "ready"
    assert not snapshot["operations"] and not snapshot["model_calls"] and not snapshot["attempts"]
    assert snapshot["job"]["model_count"] == snapshot["job"]["tool_count"] == 0
    assert snapshot["job"]["cost_micro"] == snapshot["job"]["reserved_micro"] == 0
    assert len(deliveries) == 1 and deliveries[0]["status"] == "pending"
    record["admitted_ledger"], record["admitted_dispatches"] = snapshot, deliveries


def admit(settings, engine, scope_record, name, record, save, *, live):
    expected = LIVE_CASES[name] if live else {"question": SINGLE, "ceiling": 2}
    record.update(
        body={
            "question": expected["question"],
            "reference_date": "2026-10-23",
            "limits": {"max_model_calls": expected["ceiling"]},
        },
        idempotency_key=str(uuid4()),
        principal=scope_record.scope.principal_id,
        started_at=datetime.now(UTC).isoformat(),
    )
    auth = {"Authorization": "Bearer " + scope_record.token.get_secret_value()}
    with api(settings, name + "-admission") as (client, handle):
        record["admission_api"] = handle["identity"]
        assert client.post(ENDPOINT, json=record["body"]).status_code == 401
        assert client.post(ENDPOINT, json=record["body"], headers=auth).status_code == 422
        response = client.post(
            ENDPOINT,
            json=record["body"],
            headers={**auth, "Idempotency-Key": record["idempotency_key"]},
        )
        record["initial_http_status"], record["accepted"] = response.status_code, response.json()
        save()
        assert response.status_code == 202
        record["query_id"] = response.json()["query_id"]
        assert_pending(engine, record)
        duplicate = client.post(
            ENDPOINT,
            json=record["body"],
            headers={**auth, "Idempotency-Key": record["idempotency_key"]},
        )
        assert duplicate.status_code == 202 and duplicate.json() == response.json()
        record["duplicate_admission_verified"] = True
        save()
    assert handle["process"].poll() == 0
    record["api_exited_before_worker_started"] = True
    save()


def collect_result(settings, engine, scope_record, name, record):
    auth = {"Authorization": "Bearer " + scope_record.token.get_secret_value()}
    with api(settings, name + "-poll") as (client, handle):
        record["poll_api"] = handle["identity"]
        response = client.get(f"{ENDPOINT}/{record['query_id']}", headers=auth)
        assert response.status_code == 200
        record["completed"] = response.json()
        assert record["completed"]["status"] == "completed"
        assert record["poll_api"]["pid"] != record["admission_api"]["pid"]
        before = ledger_snapshot(engine, record["query_id"])
        response = client.post(
            ENDPOINT,
            json=record["body"],
            headers={**auth, "Idempotency-Key": record["idempotency_key"]},
        )
        assert response.status_code == 200 and response.json() == record["completed"]
        response = client.post(f"{ENDPOINT}/{record['query_id']}/resume", headers=auth)
        assert response.status_code == 200 and response.json() == record["completed"]
        assert ledger_snapshot(engine, record["query_id"]) == before
        record["duplicate_completed_post_verified"] = True
        record["completed_ledger"] = before
        record["completed_dispatches"] = dispatch_snapshot(engine, record["query_id"])


def verify_case(settings, engine, scope, name, record, *, live):
    expected = LIVE_CASES[name] if live else {"models": 2, "tools": 2}
    identifier, wrapper = record["query_id"], record["completed"]
    result = wrapper["result"]
    snapshot = ledger_snapshot(engine, identifier)
    # The saved request, idempotency key and every response must refer to this
    # exact SQL admission. Readonly adoption must never attach another run.
    job = JobStore(engine).get(identifier, scope)
    assert job is not None
    assert job["request_sha256"] == digest(TaskInput.model_validate(record["body"]))
    assert job["idem_sha256"] == digest(str(UUID(record["idempotency_key"])))
    assert record["accepted"]["query_id"] == wrapper["query_id"] == identifier
    assert record["admitted_ledger"]["job"]["query_id"] == identifier
    assert record["admitted_dispatches"][0]["query_id"] == identifier
    assert (
        record["accepted"]["dispatch"]["dispatch_id"]
        == record["admitted_dispatches"][0]["dispatch_id"]
    )
    assert snapshot == record["completed_ledger"]
    assert dispatch_snapshot(engine, identifier) == record["completed_dispatches"]
    assert record["initial_http_status"] == 202 and record["api_exited_before_worker_started"]
    assert record["duplicate_admission_verified"] and record["duplicate_completed_post_verified"]
    assert result["status"] == "completed" and result["answer"]["is_synthetic"] is True
    evidence = result["evidence"]
    assert evidence["workflow"]["checkpointed"] is True
    assert evidence["workflow"]["termination"] == "graph_terminal"
    assert len(evidence["model_calls"]) == expected["models"]
    assert len(evidence["tool_calls"]) == expected["tools"]
    assert len(snapshot["operations"]) == expected["models"] + expected["tools"]
    assert all(row["status"] == "succeeded" for row in snapshot["operations"])
    assert len(model_ids(snapshot)) == expected["models"]
    assert wrapper["budget"]["model_attempts"] == expected["models"]
    assert wrapper["budget"]["tool_attempts"] == expected["tools"]
    assert wrapper["budget"]["reserved_micro_cny"] == 0
    assert [call["tool"] for call in evidence["tool_calls"]] == [
        "plan_metrics",
        "query_metrics",
    ] * (expected["tools"] // 2)
    steps = evidence["completed_steps"]
    assert len(steps) == len(set(steps)) == expected["tools"] // 2
    answers = {section["step_id"]: section["answer"] for section in result["answer"]["sections"]}
    if name == "two_step_trend":
        assert [answers[step]["totals"]["net_sales"]["value"] for step in steps] == [47000, 25000]
        plan = {step["step_id"]: step for step in result["plan"]}
        assert plan[steps[1]]["depends_on"] == [steps[0]]
    else:
        assert answers[steps[0]]["totals"]["net_sales"]["value"] == 25000
        assert {
            row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
            for row in answers[steps[0]]["table"]["rows"]
        } == {"mall": 8000, "online": 25000, "store": -8000}
    history = QueryJournal(engine).read(identifier, scope)
    assert history["status"] == "completed" and history["result"] == result
    assert sum(event["stage"] == "finished" for event in history["events"]) == 1
    assert (
        JobStore(engine).get(identifier, scope.model_copy(update={"principal_id": "unrelated"}))
        is None
    )
    assert (
        JobStore(engine).get(
            identifier, scope.model_copy(update={"label": scope.label + "-changed"})
        )
        is None
    )
    calls = {row["model_call_id"]: row for row in evidence["model_calls"]}
    assert set(calls) == model_ids(snapshot)
    for row in snapshot["model_calls"]:
        receipt = calls[row["call_id"]]
        assert row["state"] == "settled" and row["code"] == "ok"
        assert row["principal_id"] == scope.principal_id and row["scope_sha256"] == digest(scope)
        assert (
            row["actual_micro"]
            == receipt["cost_micro_cny"]
            == cost_micro(row["input_tokens"], row["output_tokens"])
        )
        assert row["profile_sha256"] == receipt["profile_sha256"]
    cost = sum(row["actual_micro"] or 0 for row in snapshot["model_calls"])
    assert cost == wrapper["budget"]["known_cost_micro_cny"] == snapshot["job"]["cost_micro"]
    server_ids = set()
    for call in evidence["tool_calls"]:
        rows = CallJournal(engine).read(call["client_call_id"], scope)
        assert len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"}
        final = next(row for row in rows if row["phase"] == "finished")
        assert final["code"] == "ok" and final["attempt"] == 1
        assert (
            final["tool"] == call["tool"] and str(final["server_call_id"]) == call["server_call_id"]
        )
        server_ids.add(call["server_call_id"])
    audited = {}
    for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
        for line in path.read_text("utf-8").splitlines():
            event = json.loads(line)
            if event["call_id"] in server_ids:
                audited.setdefault(event["call_id"], []).append(event)
    assert set(audited) == server_ids and len(server_ids) == expected["tools"]
    for events in audited.values():
        assert len(events) == 2 and [event["event"] for event in events] == ["started", "finished"]
        assert events[-1]["code"] == "ok"
    if not live:
        assert cost == 360
        assert Counter(row["phase"] for row in record["fake_http_dispatches"]) == {
            "initial": 1,
            "review": 1,
        }
    if name == "model_receipt_saved":
        receipt = next(row for row in snapshot["receipts"] if row["op_key"] == "model:initial")
        assert receipt["model_call_id"] == record["crash_marker"]["model_call_id"]
        assert [
            row["status"] for row in sorted(snapshot["attempts"], key=lambda row: row["fence"])
        ] == ["abandoned", "completed"]
        assert record["natural_lease_expiry"] is True
    else:
        attempts = sorted(snapshot["attempts"], key=lambda row: row["fence"])
        assert 1 <= len(attempts) <= 3
        assert [row["status"] for row in attempts] == ["suspended"] * (len(attempts) - 1) + [
            "completed"
        ]
        assert all(row["finished_at"] is not None for row in attempts)
        assert [row["fence"] for row in attempts] == list(range(1, len(attempts) + 1))
        assert snapshot["job"]["fence"] == attempts[-1]["fence"]
        if len(attempts) > 1:
            assert snapshot["job"]["code"] in RETRYABLE_CODES
        if expected.get("single_attempt"):
            # Regression acceptance after migration 0009: pending writes may
            # precede their checkpoint; a storage suspension is a failure here.
            assert [row["status"] for row in attempts] == ["completed"]
            assert snapshot["job"]["code"] == "ok"
    deliveries = record["completed_dispatches"]
    assert len(deliveries) == 1 and deliveries[0]["status"] == "done"
    assert deliveries[0]["generation"] == 1
    assert deliveries[0]["query_id"] == identifier
    assert deliveries[0]["dispatch_id"] == record["admitted_dispatches"][0]["dispatch_id"]
    assert 1 <= deliveries[0]["delivery_count"] <= 3
    assert len(snapshot["attempts"]) <= deliveries[0]["delivery_count"]
    assert deliveries[0]["lease_until"] is None
    return {
        "query_id": identifier,
        "model_calls": len(calls),
        "cost_micro_cny": cost,
        "mcp_audit_pairs": len(server_ids),
        "history_finished_events": 1,
        "attempt_statuses": [
            row["status"] for row in sorted(snapshot["attempts"], key=lambda row: row["fence"])
        ],
        "delivery_count": deliveries[0]["delivery_count"],
        "persisted_job_code": snapshot["job"]["code"],
    }


def adopt_completed_attempts(settings, engine, records, saved, destination, *, live):
    """Repair only the local evidence index; never execute or poll an HTTP API.

    A process may finish before a verification assertion or driver interruption.
    Its full captured response, SQL ledgers, original admission and audits must
    already exist and pass the same case verifier before it becomes a case.
    """
    required = {
        "query_id",
        "completed",
        "completed_ledger",
        "completed_dispatches",
        "body",
        "idempotency_key",
        "accepted",
        "admitted_ledger",
        "admitted_dispatches",
    }
    for record in saved["attempts"]:
        if record["stage"] == "verified" or not required.issubset(record):
            continue
        if record["completed"].get("status") != "completed":
            continue
        name = record["case"]
        existing = saved["cases"].get(name)
        if existing is not None and existing["query_id"] != record["query_id"]:
            raise RuntimeError("readonly_adoption_case_identity_conflict")
        scope = records[record["principal"]].scope
        checks = verify_case(settings, engine, scope, name, record, live=live)
        record["checks"] = checks
        record["read_only_adoption"] = {
            "verified_at": datetime.now(UTC).isoformat(),
            "previous_verifier_error_type": record.get("error_type"),
            "provider_calls_sent": 0,
        }
        record["stage"] = "verified"
        saved["cases"][name] = record
        write_json(destination, saved)


def live_case(settings, engine, scope_record, name, saved, destination):
    assert_no_other_active(engine)
    admitted_ids = {
        row.get("query_id") or row.get("accepted", {}).get("query_id") for row in saved["attempts"]
    } - {None}
    spent_calls = sum(
        len(ledger_snapshot(engine, identifier)["model_calls"]) for identifier in admitted_ids
    )
    if spent_calls + LIVE_CASES[name]["ceiling"] > 8:
        raise RuntimeError("lesson15_real_model_call_ceiling_would_be_exceeded")
    record = {"case": name, "stage": "started"}
    saved["attempts"].append(record)

    def save():
        write_json(destination, saved)

    save()
    try:
        admit(settings, engine, scope_record, name, record, save, live=True)
        dispatch_id = record["admitted_dispatches"][0]["dispatch_id"]
        record["duplicate_redis_ids"] = asyncio.run(duplicate_messages(settings, dispatch_id))
        save()
        with owned_process(settings, "ordinary-worker", name) as handle:
            record["worker"] = handle["identity"]
            record["ordinary_cli"] = True
            assert record["worker"]["pid"] != record["admission_api"]["pid"]
            wait_completed(engine, record["query_id"], handle["process"])
            # Allow the ordinary consumer to ACK both duplicates before drain.
            time.sleep(2)
        collect_result(settings, engine, scope_record, name, record)
        record["checks"] = verify_case(
            settings, engine, scope_record.scope, name, record, live=True
        )
        record["stage"] = "verified"
        saved["cases"][name] = record
        save()
        print(json.dumps({"case": name, "status": "verified", **record["checks"]}), flush=True)
    except BaseException as error:
        record["error_type"] = type(error).__name__
        save()
        raise


def operations_client(settings):
    return Redis(
        host="127.0.0.1",
        port=settings.redis_port,
        username="datapilot_ops",
        password=load_password(settings, operations=True),
        decode_responses=True,
        protocol=2,
        socket_connect_timeout=2,
        socket_timeout=3,
        retry=Retry(NoBackoff(), 0),
    )


def restart_project_redis(original, isolated, engine, query_id, stream, redis_id):
    # Never restart a shared Redis while another queued job is active.
    for url in (original.database_url.get_secret_value(), isolated.database_url.get_secret_value()):
        candidate = engine_for(url)
        try:
            with candidate.connect() as connection:
                count = connection.scalar(
                    sa.select(sa.func.count())
                    .select_from(task_dispatches)
                    .where(
                        task_dispatches.c.status.in_(("pending", "published", "processing")),
                        task_dispatches.c.query_id != UUID(query_id),
                    )
                )
                assert count == 0, "redis_restart_refuses_other_active_jobs"
        finally:
            candidate.dispose()
    hidden = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    container = subprocess.run(
        ["docker", "compose", "ps", "-q", "redis"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        creationflags=hidden,
    ).stdout.strip()
    assert container and "\n" not in container
    inspected = json.loads(
        subprocess.run(
            ["docker", "inspect", container],
            capture_output=True,
            text=True,
            check=True,
            creationflags=hidden,
        ).stdout
    )[0]
    labels = inspected["Config"]["Labels"]
    assert labels["com.docker.compose.project"] == "datapilot"
    assert labels["com.docker.compose.service"] == "redis"
    mounts = inspected["Mounts"]
    expected = str((original.data_dir / "redis").resolve()).replace("\\", "/").lower()
    redis_mount = next(mount for mount in mounts if mount["Destination"] == "/data")
    actual = redis_mount["Source"].replace("\\", "/").lower()
    assert redis_mount["Type"] == "bind" and (actual == expected or actual.endswith(expected[2:]))
    with operations_client(isolated) as client:
        config = client.config_get("dir", "appendonly", "appendfsync", "save", "maxmemory-policy")
        assert config["dir"] == "/data" and config["appendonly"] == "yes"
        assert config["appendfsync"] == "everysec" and config["save"]
        assert config["maxmemory-policy"] == "noeviction"
        time.sleep(1.2)  # allow the configured everysec AOF flush before plain restart
        before = client.info("persistence")
        assert before["aof_enabled"] == 1 and before["aof_last_write_status"] == "ok"
    subprocess.run(
        ["docker", "restart", container],
        capture_output=True,
        check=True,
        creationflags=hidden,
        timeout=45,
    )
    until = time.monotonic() + 30
    while True:
        try:
            with operations_client(isolated) as client:
                assert client.ping()
                entries = client.xrange(stream, min=redis_id, max=redis_id)
                after = client.info("persistence")
            break
        except Exception:
            if time.monotonic() >= until:
                raise RuntimeError("redis_restart_readiness_timeout") from None
            time.sleep(0.2)
    assert entries == [
        (redis_id, {"dispatch_id": dispatch_snapshot(engine, query_id)[0]["dispatch_id"]})
    ]
    return {
        "container_id": inspected["Id"],
        "mount": {"source": redis_mount["Source"], "target": "/data"},
        "config": config,
        "stream_entry_preserved": True,
        "aof_enabled": after["aof_enabled"],
        "aof_last_write_status": after["aof_last_write_status"],
        "rdb_last_bgsave_status": after["rdb_last_bgsave_status"],
    }


def isolated_case(original, settings, engine, scope_record, name, saved, destination):
    assert_no_other_active(engine)
    record = {"case": name, "stage": "started", "real_provider_calls": False}
    saved["attempts"].append(record)

    def save():
        write_json(destination, saved)

    save()
    fake_path = settings.data_dir / "verification/fake-http-dispatch.jsonl"
    start = len(fake_path.read_text("utf-8").splitlines()) if fake_path.exists() else 0
    try:
        admit(settings, engine, scope_record, name, record, save, live=False)
        if name in {"before_publish", "after_xadd", "model_receipt_saved"}:
            with owned_process(
                settings, "worker", name + "-crash", fake=True, crash_point=name
            ) as handle:
                marker = await_file(handle["control"] / "crash-marker.json", handle["process"], 90)
                record.update(
                    crash_marker=marker,
                    crashed_worker=handle["identity"],
                    crashed_ledger=ledger_snapshot(engine, record["query_id"]),
                    crashed_dispatches=dispatch_snapshot(engine, record["query_id"]),
                )
                save()
                kill_owned_fake(settings, handle, marker)
            if name == "model_receipt_saved":
                # No owner writes, clock monkeypatch or lease shortening. A successor
                # must wait for the original SQL business+dispatch lease naturally.
                until = time.monotonic() + 65
                while True:
                    with engine.connect() as connection:
                        now = connection.exec_driver_sql("SELECT clock_timestamp()").scalar_one()
                    row = dispatch_snapshot(engine, record["query_id"])[-1]
                    if datetime.fromisoformat(row["lease_until"]) <= now:
                        break
                    assert time.monotonic() < until
                    time.sleep(0.2)
                record["natural_lease_expiry"] = True
                save()
            else:
                assert not record["crashed_ledger"]["model_calls"]
                assert record["crashed_dispatches"][0]["status"] == "pending"
                if name == "after_xadd":
                    with operations_client(settings) as client:
                        stream = "datapilot:tasks:v1:datapilot_test"
                        assert client.xrange(stream, min=marker["redis_id"], max=marker["redis_id"])
                    record["xadd_committed_before_mark_published"] = True
        else:
            with owned_process(settings, "publish", name + "-publish", fake=True) as handle:
                published = json.loads((handle["control"] / "published.json").read_text("utf-8"))
                record["published_before_fault"] = published
            assert dispatch_snapshot(engine, record["query_id"])[-1]["status"] == "published"
            stream = "datapilot:tasks:v1:datapilot_test"
            if name == "redis_stream_loss":
                assert_no_other_active(engine, record["query_id"])
                with operations_client(settings) as client:
                    assert client.delete(stream) == 1
                record["deleted_only_test_stream"] = stream
            else:
                record["redis_restart"] = restart_project_redis(
                    original, settings, engine, record["query_id"], stream, published["redis_id"]
                )
            save()
        with owned_process(settings, "worker", name + "-successor", fake=True) as handle:
            record["successor_worker"] = handle["identity"]
            wait_completed(engine, record["query_id"], handle["process"])
            time.sleep(1.2)
        collect_result(settings, engine, scope_record, name, record)
        record["fake_http_dispatches"] = [
            json.loads(line) for line in fake_path.read_text("utf-8").splitlines()[start:]
        ]
        record["checks"] = verify_case(
            settings, engine, scope_record.scope, name, record, live=False
        )
        if name == "redis_stream_loss":
            assert record["completed_dispatches"][-1]["publish_count"] >= 2
        record["stage"] = "verified"
        saved["cases"][name] = record
        save()
        print(
            json.dumps(
                {
                    "case": name,
                    "status": "verified",
                    "real_provider_calls": False,
                    **record["checks"],
                }
            ),
            flush=True,
        )
    except BaseException as error:
        record["error_type"] = type(error).__name__
        save()
        raise


def isolated_settings(original, root=None):
    fresh = root is None
    root = root or original.data_dir / "tmp" / f"15-isolated-{uuid4().hex}"
    scope = TrustedScope(
        principal_id="stage15-isolated",
        label="第15课隔离故障模拟组织",
        org_id="org_reference",
        metric_ids=frozenset(item.id for item in load_catalog().metrics),
        dimension_ids=frozenset(item.id for item in load_catalog().dimensions),
    )
    if fresh:
        initialize_storage(root)
        (root / "tmp").mkdir(exist_ok=True)
        (root / "secrets").mkdir(exist_ok=True)
        write_json(
            root / "secrets/model-local.json",
            {"host": "https://dashscope.aliyuncs.com", "api_key": FAKE_KEY},
        )
        write_json(
            root / "secrets/semantic-access.json",
            {"principals": [{"token": FAKE_BEARER, "scope": scope.model_dump(mode="json")}]},
        )
        # Redis authentication is genuinely required; copy the two project-local
        # private files without ever reading their plaintext into the report.
        for name in ("redis-password.txt", "redis-ops-password.txt"):
            shutil.copyfile(original.data_dir / "secrets" / name, root / "secrets" / name)
        Vault.prepare(root)
    settings = original.model_copy(
        update={
            "data_dir": root,
            "environment": "test",
            "database_enabled": True,
            "model_enabled": True,
            "queue_enabled": True,
            "semantic_access_file": root / "secrets/semantic-access.json",
            "database_url": SecretStr(
                local_url(original, "app", "datapilot_test").render_as_string(hide_password=False)
            ),
            "analytics_database_url": SecretStr(
                local_url(original, "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    return settings


def run(arguments):
    original = Settings()
    if arguments.evidence != "live" and not arguments.resume:
        raise ValueError("--evidence is only applicable to --resume")
    original.data_dir.joinpath("verification").mkdir(exist_ok=True)
    isolated = arguments.isolated_crash or arguments.evidence == "isolated"
    destination = original.data_dir / (
        "verification/15-isolated-cases.json" if isolated else "verification/15-live-cases.json"
    )
    saved = (
        json.loads(destination.read_text("utf-8"))
        if destination.exists()
        else {
            "cases": {},
            "attempts": [],
            "real_provider_calls": not isolated,
            "main_database_fault_kill_performed": False,
        }
    )
    if arguments.resume and not saved["attempts"]:
        raise RuntimeError("no_saved_lesson15_evidence")
    if isolated:
        settings = isolated_settings(
            original, Path(saved["isolated_data_dir"]) if "isolated_data_dir" in saved else None
        )
        saved["isolated_data_dir"] = str(settings.data_dir)
    else:
        settings = original
    assert settings.queue_enabled and settings.database_enabled and settings.model_enabled
    app = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    expected_database = "datapilot_test" if isolated else "datapilot"
    records = {
        record.scope.principal_id: record for record in load_access(settings.semantic_access_file)
    }
    selected = records["stage15-isolated" if isolated else "local-reference"]
    directory = original.data_dir / "datasets/retail-v1-s20261023-n1000"
    dataset, _ = load_bundle(directory)
    try:
        for engine in (app, reader):
            with engine.connect() as connection:
                assert (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    == expected_database
                )
        with reader.connect() as connection:
            baseline = verify_rows(connection, dataset)
        assert saved.get("business_baseline", baseline) == baseline
        saved["business_baseline"] = baseline
        manifest_hash = hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
        adopt_completed_attempts(settings, app, records, saved, destination, live=not isolated)
        if not arguments.resume:
            names = ISOLATED_CASES if isolated else tuple(LIVE_CASES)
            if arguments.case:
                assert arguments.case in names
                names = (arguments.case,)
            # Preserve failed paid admissions for readonly investigation, never
            # silently buy another attempt under the same lesson budget.
            incomplete = [row for row in saved["attempts"] if row["stage"] != "verified"]
            if incomplete:
                raise RuntimeError("incomplete_saved_attempt_requires_readonly_investigation")
            for name in names:
                if name in saved["cases"]:
                    continue
                if isolated:
                    isolated_case(original, settings, app, selected, name, saved, destination)
                else:
                    live_case(settings, app, selected, name, saved, destination)
        checks = {}
        for name, record in saved["cases"].items():
            checks[name] = verify_case(
                settings, app, records[record["principal"]].scope, name, record, live=not isolated
            )
            assert (
                record["completed"]["result"]["evidence"]["data_batch"]["manifest_sha256"]
                == manifest_hash
            )
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == baseline
        # Failed experiments still cost money and reserve budget. Account for
        # every admitted attempt, including evidence that never reached cases.
        attempt_ledgers, all_model_calls = {}, {}
        for attempt in saved["attempts"]:
            identifier = attempt.get("query_id") or attempt.get("accepted", {}).get("query_id")
            if identifier is None:
                continue
            snapshot = ledger_snapshot(app, identifier)
            attempt_ledgers[identifier] = snapshot
            for row in snapshot["model_calls"]:
                all_model_calls[row["call_id"]] = row
        total_calls = len(all_model_calls)
        total_cost = sum(row["actual_micro"] or 0 for row in all_model_calls.values())
        if not isolated:
            assert total_calls <= 8
        expected = set(ISOLATED_CASES if isolated else LIVE_CASES)
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "readonly_revalidation": arguments.resume,
            "all_cases_verified": set(checks) == expected
            and all(row["stage"] == "verified" for row in saved["attempts"]),
            "cases": checks,
            "course_model_calls": total_calls,
            "course_cost_micro_cny": total_cost,
            "attempt_job_ledgers": attempt_ledgers,
            "course_model_call_ledger": list(all_model_calls.values()),
            "business_rows_unchanged": baseline,
            "real_provider_calls": not isolated,
            "real_supplier_cost_micro_cny": 0 if isolated else total_cost,
            "main_database_fault_kill_performed": False,
            "unfinished_attempts": [
                {"case": row["case"], "query_id": row.get("query_id"), "stage": row["stage"]}
                for row in saved["attempts"]
                if row["stage"] != "verified"
            ],
        }
        report_path = original.data_dir / (
            "verification/15-isolated-verification.json"
            if isolated
            else "verification/15-task-verification.json"
        )
        write_json(report_path, report)
        print(
            json.dumps(
                {
                    "status": "passed" if not report["unfinished_attempts"] else "incomplete",
                    "all_cases_verified": report["all_cases_verified"],
                    "cases": len(checks),
                    "course_model_calls": total_calls,
                    "course_cost_micro_cny": total_cost,
                    "real_provider_calls": not isolated,
                    "report": str(report_path),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
    finally:
        app.dispose()
        reader.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--live", action="store_true")
    modes.add_argument("--isolated-crash", action="store_true")
    modes.add_argument("--resume", action="store_true")
    parser.add_argument(
        "--evidence",
        choices=("live", "isolated"),
        default="live",
        help="Saved evidence to revalidate with --resume",
    )
    parser.add_argument("--case", choices=(*LIVE_CASES, *ISOLATED_CASES))
    try:
        run(parser.parse_args())
    except Exception as error:
        print(json.dumps({"status": "failed", "error_type": type(error).__name__}), flush=True)
        raise SystemExit(1) from None

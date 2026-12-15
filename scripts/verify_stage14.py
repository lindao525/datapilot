"""Stage 14 real paid recovery cases (--live), or saved evidence revalidation (--resume).

Only --live sends real model requests. Every live case creates a new
idempotency UUID, suspends at a known safe boundary, gracefully stops that API,
and resumes in a fresh ordinary API process. The business database stays read-only.
Credentials are read in memory; reports contain neither bearer tokens nor DSNs.
--isolated-crash kills owned test API workers using fake provider HTTP and real
MCP/PostgreSQL, guarded against every database except datapilot_test.
"""

import argparse
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
import sqlalchemy as sa
from pydantic import SecretStr
from recovery_demo_worker import FAKE_BEARER, FAKE_KEY

from datapilot.analysis.journal import QueryJournal
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.journal import CallJournal
from datapilot.model.budget import BudgetLedger
from datapilot.model.contracts import cost_micro
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_checkpoints,
    analysis_jobs,
    analysis_model_receipts,
    analysis_operations,
)
from datapilot.recovery.crypto import Vault
from datapilot.recovery.service import durable_topology
from datapilot.recovery.store import JobStore
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.models import TrustedScope
from datapilot.storage import initialize_storage

ROOT = Path(__file__).resolve().parents[1]
ENDPOINT = "/api/v1/analysis-jobs"
SINGLE = (
    "查询2026年9月按渠道分组的净销售额。仅执行一个查询步骤，"
    "展示各渠道净销售额与合计事实，不推断因果。"
)
CASES = {
    "checkpoint_after_execute": {
        "mode": "pause",
        "question": (
            "先查询2026年8月净销售额，完成后再查询2026年9月净销售额。"
            "请使用两个有依赖的独立查询步骤，最后展示两期事实。"
        ),
        "models": 3,
        "tools": 4,
    },
    "model_receipt_saved": {"mode": "receipt", "question": SINGLE, "models": 2, "tools": 2},
    "tool_result_saved": {"mode": "tool", "question": SINGLE, "models": 2, "tools": 2},
    "before_finalize": {"mode": "finalize", "question": SINGLE, "models": 2, "tools": 2},
}


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".pending.json")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def safe_rows(connection, table, identifier, *columns):
    """Never copy encrypted payloads or model input into experiment reports."""
    return [
        dict(row)
        for row in connection.execute(
            sa.select(*(table.c[name] for name in columns))
            .where(table.c.query_id == UUID(identifier))
            .order_by(*table.primary_key.columns)
        ).mappings()
    ]


def ledger_snapshot(engine, identifier):
    with engine.connect() as connection:
        jobs = safe_rows(
            connection,
            analysis_jobs,
            identifier,
            "query_id",
            "status",
            "code",
            "fence",
            "model_count",
            "tool_count",
            "cost_micro",
            "reserved_micro",
            "lease_until",
            "deadline",
            "result_sha256",
        )
        assert len(jobs) == 1
        operations = safe_rows(
            connection,
            analysis_operations,
            identifier,
            "op_key",
            "kind",
            "status",
            "fence",
            "model_call_id",
            "client_call_id",
            "server_call_id",
            "cost_micro",
        )
        receipts = safe_rows(
            connection,
            analysis_model_receipts,
            identifier,
            "op_key",
            "model_call_id",
            "status",
            "actual_micro",
        )
        attempts = safe_rows(
            connection,
            analysis_attempts,
            identifier,
            "attempt_id",
            "fence",
            "status",
            "started_at",
            "finished_at",
        )
        checkpoints = connection.scalar(
            sa.select(sa.func.count())
            .select_from(analysis_checkpoints)
            .where(analysis_checkpoints.c.query_id == UUID(identifier))
        )
        ids = [row["model_call_id"] for row in operations if row["model_call_id"]]
        calls = [
            dict(row)
            for row in connection.execute(
                sa.select(
                    model_calls.c.call_id,
                    model_calls.c.state,
                    model_calls.c.code,
                    model_calls.c.actual_micro,
                    model_calls.c.input_tokens,
                    model_calls.c.output_tokens,
                    model_calls.c.scope_sha256,
                    model_calls.c.principal_id,
                    model_calls.c.profile_sha256,
                )
                .where(model_calls.c.call_id.in_(ids))
                .order_by(model_calls.c.call_id)
            ).mappings()
        ]
    # JSON normalization makes saved and freshly queried evidence comparable.
    return json.loads(
        json.dumps(
            {
                "job": jobs[0],
                "operations": operations,
                "receipts": receipts,
                "attempts": attempts,
                "checkpoint_count": checkpoints,
                "model_calls": calls,
            },
            default=str,
        )
    )


def model_ids(snapshot):
    return {row["call_id"] for row in snapshot["model_calls"]}


def worker_identity(process, control):
    """Allow the venv redirector's one direct child, never an unrelated API PID."""
    startup = json.loads((control / "startup.json").read_text(encoding="utf-8"))
    if (
        process.poll() is not None
        or startup["control"] != control.name
        or type(startup["pid"]) is not int
        or startup["pid"] <= 0
        or type(startup["parent_pid"]) is not int
        or startup["parent_pid"] <= 0
        or not (startup["pid"] == process.pid or startup["parent_pid"] == process.pid)
        or str(ROOT / "scripts/recovery_demo_worker.py") not in process.args
        or str(control) not in process.args
    ):
        raise RuntimeError("stage14_worker_startup_identity_mismatch")
    return {**startup, "launcher_pid": process.pid}


@contextmanager
def worker(settings, mode, label, *, fake=False, crash_point=None, handle=None):
    control = settings.data_dir / "tmp" / f"14-worker-{label}-{uuid4().hex}"
    control.mkdir(parents=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DATAPILOT_")}
    env.update(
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
    ):
        value = getattr(settings, field)
        if value is not None:
            env["DATAPILOT_" + field.upper()] = (
                value.get_secret_value() if hasattr(value, "get_secret_value") else str(value)
            )
    log = settings.data_dir / "verification" / "14-api-process.log"
    with log.open("a", encoding="utf-8") as output:
        command = [
            sys.executable,
            str(ROOT / "scripts/recovery_demo_worker.py"),
            "--mode",
            mode,
            "--port",
            str(port),
            "--control-dir",
            str(control),
        ]
        if fake:
            command.append("--fake-model")
        if crash_point:
            command.extend(["--crash-point", crash_point])
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=output,
            stderr=output,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        if handle is not None:
            handle["process"] = process
        try:
            with httpx2.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=400, trust_env=False
            ) as client:
                for _ in range(300):
                    if process.poll() is not None:
                        raise RuntimeError("stage14_worker_startup_failed")
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("stage14_worker_readiness_timeout")
                identity = worker_identity(process, control)
                if handle is not None:
                    handle["startup"] = identity
                write_json(control / "verified-startup.json", identity)
                yield client, control, identity["pid"]
        finally:
            # Normal Uvicorn shutdown after a settled HTTP response, no main-DB crash.
            (control / "stop").write_text("stop\n", encoding="ascii")
            try:
                process.wait(timeout=45)
            except subprocess.TimeoutExpired:
                raise RuntimeError("stage14_worker_graceful_stop_timeout") from None


def check_result(name, record):
    expected = CASES[name]
    wrapper = record["completed"]
    result = wrapper["result"]
    assert record["initial_http_status"] == 202
    assert record["paused"]["status"] == "suspended"
    assert record["paused"]["checkpointed"] is True
    assert datetime.fromisoformat(record["paused"]["lease_until"]) <= datetime.now(UTC)
    assert record["resume_http_status"] == 200 and wrapper["status"] == "completed"
    assert result["status"] == "completed" and result["answer"]["is_synthetic"] is True
    evidence = result["evidence"]
    assert evidence["workflow"]["checkpointed"] is True
    assert evidence["workflow"]["termination"] == "graph_terminal"
    assert len(evidence["model_calls"]) == expected["models"]
    assert len(evidence["tool_calls"]) == expected["tools"]
    assert [r["tool"] for r in evidence["tool_calls"]] == ["plan_metrics", "query_metrics"] * (
        expected["tools"] // 2
    )
    assert wrapper["budget"]["model_attempts"] == expected["models"]
    assert wrapper["budget"]["tool_attempts"] == expected["tools"]
    assert wrapper["budget"]["reserved_micro_cny"] == 0
    done = evidence["completed_steps"]
    assert len(done) == len(set(done)) == expected["tools"] // 2
    sections = {section["step_id"]: section["answer"] for section in result["answer"]["sections"]}
    if name == "checkpoint_after_execute":
        assert [sections[key]["totals"]["net_sales"]["value"] for key in done] == [47000, 25000]
        plan = {s["step_id"]: s for s in result["plan"]}
        assert plan[done[1]]["depends_on"] == [done[0]]
    else:
        section = sections[done[0]]
        assert section["totals"]["net_sales"]["value"] == 25000
        assert {
            row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
            for row in section["table"]["rows"]
        } == {"mall": 8000, "online": 25000, "store": -8000}
    before, after = record["paused_ledger"], record["completed_ledger"]
    assert before["checkpoint_count"] > 0 and after["checkpoint_count"] > 0
    assert len(after["attempts"]) == 2
    assert [r["status"] for r in sorted(after["attempts"], key=lambda r: r["fence"])] == [
        "suspended",
        "completed",
    ]
    assert model_ids(before) <= model_ids(after)
    assert len(model_ids(after)) == expected["models"]
    assert len(after["operations"]) == expected["models"] + expected["tools"]
    assert all(row["status"] == "succeeded" for row in after["operations"])
    if name == "model_receipt_saved":
        initial = next(r for r in before["receipts"] if r["op_key"] == "model:initial")
        resumed = next(r for r in after["receipts"] if r["op_key"] == "model:initial")
        assert initial["model_call_id"] == resumed["model_call_id"]
        assert len(model_ids(before)) == 1
    if name in {"tool_result_saved", "before_finalize"}:
        initial_tools = {
            r["op_key"]: r["server_call_id"] for r in before["operations"] if r["kind"] == "tool"
        }
        final_tools = {
            r["op_key"]: r["server_call_id"] for r in after["operations"] if r["kind"] == "tool"
        }
        assert initial_tools == final_tools and len(final_tools) == 2
    if name == "before_finalize":
        assert model_ids(before) == model_ids(after)
    assert record["first_worker_pid"] != record["resume_worker_pid"]
    assert record["idempotent_post_verified"] and record["idempotent_resume_verified"]


def live_case(settings, app, records, name, saved, destination):
    case = CASES[name]
    body = {"question": case["question"], "reference_date": "2026-10-23"}
    key = str(uuid4())
    auth = {"Authorization": "Bearer " + records["local-reference"].token.get_secret_value()}
    other = {"Authorization": "Bearer " + records["local-east"].token.get_secret_value()}
    record = {
        "case": name,
        "principal": "local-reference",
        "idempotency_key": key,
        "body": body,
        "started_at": datetime.now(UTC).isoformat(),
        "stage": "starting",
    }
    saved["attempts"].append(record)
    write_json(destination, saved)
    try:
        with worker(settings, case["mode"], name) as (client, control, pid):
            record["first_worker_pid"] = pid
            record["first_worker_startup"] = json.loads(
                (control / "verified-startup.json").read_text(encoding="utf-8")
            )
            assert client.get(ENDPOINT + "/workflow").status_code == 401
            assert client.post(ENDPOINT, json=body).status_code == 401
            assert client.post(ENDPOINT, json=body, headers=auth).status_code == 422
            assert client.get(ENDPOINT + "/workflow", headers=auth).json() == durable_topology()
            response = client.post(ENDPOINT, headers={**auth, "Idempotency-Key": key}, json=body)
            record.update(
                initial_http_status=response.status_code,
                paused=response.json(),
                stage="paused_response",
            )
            write_json(destination, saved)
            assert response.status_code == 202 and response.json()["status"] == "suspended"
            identifier = response.json()["query_id"]
            record["query_id"] = identifier
            record["paused_ledger"] = ledger_snapshot(app, identifier)
            if case["mode"] != "pause":
                marker = json.loads((control / "interrupted.json").read_text(encoding="utf-8"))
                assert marker["pid"] == pid and marker["query_id"] == identifier
                assert marker["parent_pid"] == record["first_worker_startup"]["parent_pid"]
                assert marker["control"] == control.name
                record["interruption_marker"] = marker
            write_json(destination, saved)
        record["stage"] = "first_process_stopped"
        write_json(destination, saved)
        with worker(settings, "normal", name + "-resume") as (client, control, pid):
            record["resume_worker_pid"] = pid
            record["resume_worker_startup"] = json.loads(
                (control / "verified-startup.json").read_text(encoding="utf-8")
            )
            for method, path in (
                ("GET", f"{ENDPOINT}/{identifier}"),
                ("POST", f"{ENDPOINT}/{identifier}/resume"),
            ):
                assert client.request(method, path, headers=other).status_code == 404
                assert (
                    client.request(
                        method, path, headers={"X-Principal-Id": "local-reference"}
                    ).status_code
                    == 401
                )
            assert (
                client.get(f"{ENDPOINT}/{identifier}", headers=auth).json()["status"] == "suspended"
            )
            response = client.post(f"{ENDPOINT}/{identifier}/resume", headers=auth)
            record.update(
                resume_http_status=response.status_code,
                completed=response.json(),
                stage="resumed_response",
            )
            write_json(destination, saved)
            assert response.status_code == 200 and response.json()["status"] == "completed"
            record["completed_ledger"] = ledger_snapshot(app, identifier)
            result = response.json()
            assert client.get(f"{ENDPOINT}/{identifier}", headers=auth).json() == result
            assert client.post(f"{ENDPOINT}/{identifier}/resume", headers=auth).json() == result
            record["idempotent_resume_verified"] = True
            assert (
                client.post(ENDPOINT, headers={**auth, "Idempotency-Key": key}, json=body).json()
                == result
            )
            record["idempotent_post_verified"] = True
            assert ledger_snapshot(app, identifier) == record["completed_ledger"]
        record["stage"] = "completed"
        check_result(name, record)
        saved["cases"][name] = record
        write_json(destination, saved)
        print(json.dumps({"case": name, "status": "completed", "query_id": identifier}), flush=True)
    except BaseException as exc:
        record["error_type"] = type(exc).__name__
        write_json(destination, saved)
        raise


def verify_saved(settings, app, records, saved, before, directory):
    histories, ledgers, all_calls, server_ids = {}, {}, {}, set()
    journal = QueryJournal(app)
    for attempt in saved["attempts"]:
        identifier = attempt.get("query_id") or attempt.get("paused", {}).get("query_id")
        if not identifier:
            continue
        scope = records[attempt["principal"]].scope
        snapshot = ledger_snapshot(app, identifier)
        ledgers[identifier] = snapshot
        histories[identifier] = journal.read(identifier, scope)
        for row in snapshot["model_calls"]:
            all_calls[row["call_id"]] = row
    for name, record in saved["cases"].items():
        check_result(name, record)
        identifier, result = record["query_id"], record["completed"]["result"]
        snapshot, history = ledgers[identifier], histories[identifier]
        assert snapshot == record["completed_ledger"]
        assert history["status"] == "completed" and history["result"] == result
        assert sum(event["stage"] == "finished" for event in history["events"]) == 1
        scope = records[record["principal"]].scope
        assert (
            JobStore(app).get(identifier, scope.model_copy(update={"principal_id": "different"}))
            is None
        )
        changed_scope = scope.model_copy(update={"label": scope.label + "-changed"})
        assert JobStore(app).get(identifier, changed_scope) is None
        assert journal.read(identifier, records["local-east"].scope) is None
        receipts = {r["model_call_id"]: r for r in result["evidence"]["model_calls"]}
        assert set(receipts) == model_ids(snapshot)
        for row in snapshot["model_calls"]:
            receipt = receipts[row["call_id"]]
            assert row["state"] == "settled" and row["code"] == "ok"
            assert row["principal_id"] == scope.principal_id and row["scope_sha256"] == digest(
                scope
            )
            assert (
                row["actual_micro"]
                == receipt["cost_micro_cny"]
                == cost_micro(row["input_tokens"], row["output_tokens"])
            )
            assert row["profile_sha256"] == receipt["profile_sha256"]
        actual = sum(r["actual_micro"] or 0 for r in snapshot["model_calls"])
        assert actual == record["completed"]["budget"]["known_cost_micro_cny"]
        for call in result["evidence"]["tool_calls"]:
            rows = CallJournal(app).read(call["client_call_id"], scope)
            assert len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"}
            finished = next(row for row in rows if row["phase"] == "finished")
            assert finished["code"] == "ok" and finished["attempt"] == 1
            assert finished["tool"] == call["tool"]
            assert str(finished["server_call_id"]) == call["server_call_id"]
            assert call["server_call_id"] not in server_ids
            server_ids.add(call["server_call_id"])
        assert (
            result["evidence"]["data_batch"]["manifest_sha256"]
            == hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
        )
    audited = {}
    for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if event["call_id"] in server_ids:
                audited.setdefault(event["call_id"], []).append(event)
    assert set(audited) == server_ids
    for events in audited.values():
        assert len(events) == 2 and [e["event"] for e in events] == ["started", "finished"]
        assert events[-1]["code"] == "ok"
    return {
        "verified_at": datetime.now(UTC).isoformat(),
        "cases": saved["cases"],
        "attempts": saved["attempts"],
        "verified_histories": histories,
        "verified_job_ledgers": ledgers,
        "course_model_calls": list(all_calls.values()),
        "course_cost_micro_cny": sum(r["actual_micro"] or 0 for r in all_calls.values()),
        "business_rows_unchanged": before,
        "compiled_topology": durable_topology(),
        "all_cases_verified": set(saved["cases"]) == set(CASES),
        "mcp_business_call_audit_pairs_verified": len(server_ids),
        "budget": BudgetLedger(app).snapshot(),
        "real_provider_calls": True,
        "main_database_fault_kill_performed": False,
    }


def kill_owned_worker(process, control, marker):
    """Kill only this driver's still-running child, never a generic Python process."""
    identity = worker_identity(process, control)
    verified = json.loads((control / "verified-startup.json").read_text(encoding="utf-8"))
    if (
        process.poll() is not None
        or identity != verified
        or marker["pid"] != identity["pid"]
        or marker["parent_pid"] != identity["parent_pid"]
        or marker["control"] != control.name
        or str(ROOT / "scripts/recovery_demo_worker.py") not in process.args
        or str(control) not in process.args
        or "--fake-model" not in process.args
    ):
        raise RuntimeError("isolated_crash_child_identity_mismatch")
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
            raise RuntimeError("isolated_crash_process_group_mismatch")
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=15)


def isolated_crash_case(settings, app, owner, scope, name, report, destination):
    """Real process death with fake provider HTTP, real PG and real stdio MCP."""
    body = {"question": SINGLE, "reference_date": "2026-10-23"}
    key = str(uuid4())
    auth = {"Authorization": "Bearer " + FAKE_BEARER}
    record = {"case": name, "idempotency_key": key, "stage": "starting"}
    report["attempts"].append(record)
    write_json(destination, report)
    dispatch_path = settings.data_dir / "verification/fake-http-dispatch.jsonl"
    initial_dispatches = (
        len(dispatch_path.read_text(encoding="utf-8").splitlines()) if dispatch_path.exists() else 0
    )
    handle = {}
    try:
        with worker(settings, "normal", name, fake=True, crash_point=name, handle=handle) as (
            client,
            control,
            pid,
        ):
            record["first_worker_pid"] = pid
            record["first_worker_startup"] = handle["startup"]
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(
                    client.post,
                    ENDPOINT,
                    json=body,
                    headers={**auth, "Idempotency-Key": key},
                )
                marker_path = control / "crash-marker.json"
                for _ in range(600):
                    if marker_path.exists():
                        break
                    if pending.done():
                        raise RuntimeError("isolated_crash_request_finished_before_marker")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("isolated_crash_marker_timeout")
                marker = json.loads(marker_path.read_text(encoding="utf-8"))
                assert marker["event"] == name and marker["pid"] == pid
                identifier = str(UUID(marker["query_id"]))
                assert JobStore(app).get(identifier, scope) is not None
                record.update(query_id=identifier, crash_marker=marker, stage="marker_committed")
                write_json(destination, report)
                kill_owned_worker(handle["process"], control, marker)
                try:
                    pending.result(timeout=15)
                except httpx2.HTTPError as exc:
                    record["lost_http_response_error"] = type(exc).__name__
                else:
                    raise AssertionError("isolated crash unexpectedly returned an HTTP response")
        record["crashed_ledger"] = ledger_snapshot(app, identifier)
        if name == "model_receipt_saved":
            assert record["crashed_ledger"]["job"]["status"] == "running"
            # Only this isolated worker's exact job lease is shortened by owner.
            with owner.begin() as connection:
                assert (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    == "datapilot_test"
                )
                update = connection.execute(
                    sa.update(analysis_jobs)
                    .where(
                        analysis_jobs.c.query_id == UUID(identifier),
                        analysis_jobs.c.principal_id == scope.principal_id,
                        analysis_jobs.c.status == "running",
                        analysis_jobs.c.fence == record["crashed_ledger"]["job"]["fence"],
                    )
                    .values(lease_until=sa.func.clock_timestamp() - sa.text("interval '1 second'"))
                )
                assert update.rowcount == 1
            record["isolated_lease_expired_by_owner"] = True
        else:
            assert record["crashed_ledger"]["job"]["status"] == "completed"
            record["result_committed_before_http_response"] = QueryJournal(app).read(
                identifier, scope
            )["result"]
        write_json(destination, report)
        with worker(settings, "normal", name + "-resume", fake=True) as (client, control, pid):
            assert pid != record["first_worker_pid"]
            record["resume_worker_pid"] = pid
            record["resume_worker_startup"] = json.loads(
                (control / "verified-startup.json").read_text(encoding="utf-8")
            )
            response = client.post(f"{ENDPOINT}/{identifier}/resume", headers=auth)
            record.update(resume_http_status=response.status_code, completed=response.json())
            write_json(destination, report)
            assert response.status_code == 200 and response.json()["status"] == "completed"
            baseline = ledger_snapshot(app, identifier)
            result = response.json()
            assert (
                client.post(ENDPOINT, json=body, headers={**auth, "Idempotency-Key": key}).json()
                == result
            )
            assert client.post(f"{ENDPOINT}/{identifier}/resume", headers=auth).json() == result
            assert ledger_snapshot(app, identifier) == baseline
            record["completed_ledger"] = baseline
        result = record["completed"]["result"]
        evidence = result["evidence"]
        assert result["status"] == "completed" and evidence["workflow"]["checkpointed"] is True
        assert len(evidence["model_calls"]) == 2 and len(evidence["tool_calls"]) == 2
        assert len(model_ids(record["completed_ledger"])) == 2
        assert model_ids(record["crashed_ledger"]) <= model_ids(record["completed_ledger"])
        section = result["answer"]["sections"][0]["answer"]
        assert section["totals"]["net_sales"]["value"] == 25000
        assert {
            row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
            for row in section["table"]["rows"]
        } == {"mall": 8000, "online": 25000, "store": -8000}
        history = QueryJournal(app).read(identifier, scope)
        assert history["result"] == result
        assert sum(e["stage"] == "finished" for e in history["events"]) == 1
        record["verified_history"] = history
        server_ids = set()
        for call in evidence["tool_calls"]:
            audit_rows = CallJournal(app).read(call["client_call_id"], scope)
            assert len(audit_rows) == 2
            assert {row["phase"] for row in audit_rows} == {"started", "finished"}
            finished = next(row for row in audit_rows if row["phase"] == "finished")
            assert finished["attempt"] == 1 and finished["code"] == "ok"
            assert str(finished["server_call_id"]) == call["server_call_id"]
            server_ids.add(call["server_call_id"])
        audited = {}
        for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                event = json.loads(line)
                if event["call_id"] in server_ids:
                    audited.setdefault(event["call_id"], []).append(event)
        assert set(audited) == server_ids and len(server_ids) == 2
        for events in audited.values():
            assert len(events) == 2 and [event["event"] for event in events] == [
                "started",
                "finished",
            ]
            assert events[-1]["code"] == "ok"
        record["mcp_business_audit_pairs_verified"] = len(server_ids)
        record["fake_ledger_cost_micro_cny"] = sum(
            row["actual_micro"] or 0 for row in record["completed_ledger"]["model_calls"]
        )
        assert record["fake_ledger_cost_micro_cny"] == 360
        dispatches = [
            json.loads(line)
            for line in dispatch_path.read_text(encoding="utf-8").splitlines()[initial_dispatches:]
        ]
        assert Counter(d["phase"] for d in dispatches) == {"initial": 1, "review": 1}
        record["fake_http_dispatches"] = dispatches
        if name == "model_receipt_saved":
            initial = next(
                r for r in record["completed_ledger"]["receipts"] if r["op_key"] == "model:initial"
            )
            assert initial["model_call_id"] == record["crash_marker"]["model_call_id"]
            statuses = [
                r["status"]
                for r in sorted(record["completed_ledger"]["attempts"], key=lambda r: r["fence"])
            ]
            assert statuses == ["abandoned", "completed"]
        else:
            assert record["result_committed_before_http_response"] == result
            assert record["crashed_ledger"] == record["completed_ledger"]
            assert len(record["completed_ledger"]["attempts"]) == 1
        record["stage"] = "verified"
        report["cases"][name] = record
        write_json(destination, report)
        print(
            json.dumps(
                {"case": name, "status": "isolated_crash_verified", "real_provider_calls": False}
            ),
            flush=True,
        )
    except BaseException as exc:
        record["error_type"] = type(exc).__name__
        write_json(destination, report)
        raise


def isolated_crashes(original):
    root = original.data_dir / "tmp" / f"14-isolated-{uuid4().hex}"
    initialize_storage(root)
    (root / "tmp").mkdir()
    secrets = root / "secrets"
    secrets.mkdir()
    scope = TrustedScope(
        principal_id="stage14-isolated",
        label="第14课隔离故障模拟组织",
        org_id="org_reference",
        metric_ids=frozenset(item.id for item in load_catalog().metrics),
        dimension_ids=frozenset(item.id for item in load_catalog().dimensions),
    )
    # Generate independent fake files. Do not copy any real key or bearer file.
    write_json(
        secrets / "model-local.json",
        {"host": "https://dashscope.aliyuncs.com", "api_key": FAKE_KEY},
    )
    access_path = secrets / "semantic-access.json"
    write_json(
        access_path,
        {"principals": [{"token": FAKE_BEARER, "scope": scope.model_dump(mode="json")}]},
    )
    Vault.prepare(root)
    settings = original.model_copy(
        update={
            "data_dir": root,
            "environment": "test",
            "database_enabled": True,
            "model_enabled": True,
            "semantic_access_file": access_path,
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
    engines = {
        role: engine_for(local_url(original, role, "datapilot_test"))
        for role in ("owner", "app", "reader")
    }
    destination = original.data_dir / "verification/14-isolated-crash-verification.json"
    report = (
        json.loads(destination.read_text(encoding="utf-8"))
        if destination.exists()
        else {"attempts": [], "cases": {}, "real_provider_calls": False}
    )
    report["isolated_data_dir"] = str(root)
    report["verified_at"] = datetime.now(UTC).isoformat()
    report["all_cases_verified"] = False
    try:
        for engine in engines.values():
            with engine.connect() as connection:
                if (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    != "datapilot_test"
                ):
                    raise RuntimeError("isolated_crash_refuses_non_test_database")
        dataset, _ = load_bundle(original.data_dir / "datasets/retail-v1-s20261023-n1000")
        with engines["reader"].connect() as connection:
            before = verify_rows(connection, dataset)
        report["business_rows_before"] = before
        for name in ("model_receipt_saved", "after_finalize"):
            isolated_crash_case(
                settings, engines["app"], engines["owner"], scope, name, report, destination
            )
        with engines["reader"].connect() as connection:
            assert verify_rows(connection, dataset) == before
        report.update(
            all_cases_verified=True,
            business_rows_unchanged=before,
            real_supplier_cost_micro_cny=0,
            main_database_fault_kill_performed=False,
        )
        write_json(destination, report)
    finally:
        for engine in engines.values():
            engine.dispose()


def main(args):
    settings = Settings()
    if args.isolated_crash:
        if args.case:
            raise ValueError("--case is only for live recovery scenarios")
        isolated_crashes(settings)
        return
    if not settings.database_enabled or not settings.model_enabled:
        raise RuntimeError("stage14_requires_enabled_database_and_model")
    records = {r.scope.principal_id: r for r in load_access(settings.semantic_access_file)}
    app = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    destination = settings.data_dir / "verification/14-live-cases.json"
    report_path = settings.data_dir / "verification/14-recovery-verification.json"
    dataset_dir = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
    saved = (
        json.loads(destination.read_text(encoding="utf-8"))
        if destination.exists()
        else {"cases": {}, "attempts": [], "real_provider_calls": True}
    )
    if args.resume and not saved["attempts"]:
        raise RuntimeError("stage14_no_saved_live_attempts")
    try:
        with app.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
        dataset, _ = load_bundle(dataset_dir)
        with reader.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
            before = verify_rows(connection, dataset)
        if "business_baseline" in saved:
            assert saved["business_baseline"] == before
        else:
            saved["business_baseline"] = before
        if args.live:
            for name in [args.case] if args.case else CASES:
                live_case(settings, app, records, name, saved, destination)
        report = verify_saved(settings, app, records, saved, before, dataset_dir)
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == before
        write_json(report_path, report)
        print(
            json.dumps(
                {
                    "status": "passed",
                    "cases": len(saved["cases"]),
                    "all_cases_verified": report["all_cases_verified"],
                    "model_calls": len(report["course_model_calls"]),
                    "course_cost_micro_cny": report["course_cost_micro_cny"],
                }
            ),
            flush=True,
        )
    finally:
        app.dispose()
        reader.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument(
        "--live", action="store_true", help="Explicitly authorize real paid model calls"
    )
    modes.add_argument(
        "--resume", action="store_true", help="Only revalidate saved evidence; no HTTP/model calls"
    )
    modes.add_argument(
        "--isolated-crash",
        action="store_true",
        help=(
            "Kill only owned disposable API workers in datapilot_test; "
            "fake provider HTTP, real MCP/PG"
        ),
    )
    parser.add_argument("--case", choices=CASES)
    try:
        main(parser.parse_args())
    except Exception as exc:
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}), flush=True)
        raise SystemExit(1) from None

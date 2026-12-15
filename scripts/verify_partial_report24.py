"""Owned lesson 24 partial-workflow failure and real HTTP report-refusal experiment.

--prepare writes private experiment files only. --run requires the separately
initialized acceptance24 PostgreSQL cluster on loopback:55435/datapilot.
The HTTP model transport and final tool refusal are explicit test substitutes;
the first step uses the ordinary MCP subprocess, reader role and PostgreSQL RLS.
No production mock setting, request-controlled fault or SQL-seeded failed task.
"""

import argparse
import asyncio
import hashlib
import json
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
import sqlalchemy as sa
import uvicorn
from sqlalchemy.engine import URL

from datapilot.analysis.answer import build_answer
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.identity.store import IdentityStore
from datapilot.mcp_client.factory import create_gateway
from datapilot.mcp_client.journal import CallJournal
from datapilot.mcp_client.models import CallResult
from datapilot.model.provider import ModelService
from datapilot.observability import close_recorders
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_observability import execution_spans
from datapilot.persistence.schema_recovery import (
    analysis_checkpoints,
    analysis_jobs,
    analysis_operations,
)
from datapilot.persistence.schema_reports import report_artifacts
from datapilot.recovery.crypto import Vault
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.catalog import CURRENT_VERSION, digest, load_catalog
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.storage import initialize_storage
from datapilot.tasks.store import QueueStore

ROOT = Path(__file__).resolve().parents[1]
ACCEPTANCE = (ROOT / "data/acceptance24").resolve()
def fake_key(*, create=False):
    """Read private stub configuration, or generate its first isolated value."""
    path = ROOT / "data/acceptance24/partial-report/secrets/model-local.json"
    if path.is_file():
        value = json.loads(path.read_text("utf-8-sig"))["api_key"]
        if not isinstance(value, str) or not value:
            raise ValueError("isolated model configuration has an invalid key")
        return value
    if not create:
        raise ValueError("isolated model configuration must be prepared first")
    return secrets.token_urlsafe(32)
FAULT_CODE = "query_execution_failed"
QUESTION = "先查询2026年9月按渠道净销售额，再查询2026年8月按渠道净销售额。"


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str), "utf-8")


def checked_root(root):
    root = root.resolve()
    if root != ACCEPTANCE / "partial-report" or (sys.platform == "win32" and root.drive != "D:"):
        raise ValueError("partial experiment requires acceptance24/partial-report on D drive")
    for path in (ACCEPTANCE, root):
        if path.is_symlink() or path.is_junction():
            raise ValueError("linked acceptance paths are forbidden")
    return root


def prepare(root, credentials_file):
    root = checked_root(root)
    credentials_file = credentials_file.resolve()
    if credentials_file != ACCEPTANCE / "secrets/db-local.json":
        raise ValueError("only the owned acceptance24 credential file is accepted")
    if (root / "experiment.json").exists():
        raise ValueError("experiment already prepared; preserve earlier evidence")
    initialize_storage(root)
    (root / "tmp").mkdir(exist_ok=True)
    write_json(
        root / "secrets/model-local.json",
        {
            "host": "https://dashscope.aliyuncs.com",
            "api_key": fake_key(create=True),
        },
    )
    Vault.prepare(root)
    write_json(
        root / "experiment.json",
        {
            "method": "partial-report24-fixed-fault-v1",
            "credentials_file": str(credentials_file),
            "database": "datapilot",
            "port": 55435,
            "real_provider_calls": False,
            "model_transport": "httpx2.MockTransport; deterministic substitute, not a real model",
            "fault": "trusted gateway factory refuses second-step query_metrics before dispatch",
        },
    )
    return {"status": "prepared", "data_dir": str(root), "containers_started": False}


def load_settings(root):
    root = checked_root(root)
    manifest = json.loads((root / "experiment.json").read_text("utf-8"))
    expected = ACCEPTANCE / "secrets/db-local.json"
    if Path(manifest["credentials_file"]).resolve() != expected:
        raise ValueError("experiment credential path changed")
    if expected.is_symlink() or expected.is_junction():
        raise ValueError("linked credential file is forbidden")
    credentials = json.loads(expected.read_text("utf-8"))
    if (
        credentials["port"] != 55435
        or manifest["port"] != 55435
        or manifest["database"] != "datapilot"
    ):
        raise ValueError("experiment refuses other PostgreSQL targets")
    credential = json.loads((root / "secrets/model-local.json").read_text("utf-8"))
    if credential != {"host": "https://dashscope.aliyuncs.com", "api_key": fake_key()}:
        raise ValueError("experiment refuses real model credentials")
    urls = {
        role: URL.create(
            "postgresql+psycopg",
            username="datapilot_" + role,
            password=credentials["passwords"][role],
            host="127.0.0.1",
            port=55435,
            database="datapilot",
        )
        for role in ("app", "reader", "owner")
    }
    settings = Settings(
        _env_file=None,
        data_dir=root,
        environment="test",
        auth_mode="database",
        deployment_mode="host",
        database_enabled=True,
        model_enabled=True,
        queue_enabled=False,
        governance_enabled=False,
        query_cache_enabled=False,
        restore_quarantine=False,
        semantic_access_file=None,
        postgres_port=55435,
        database_url=urls["app"].render_as_string(hide_password=False),
        analytics_database_url=urls["reader"].render_as_string(hide_password=False),
    )
    return settings, urls


def request_for(month):
    return {
        "catalog_version": CURRENT_VERSION,
        "metrics": ["net_sales"],
        "period": {
            "kind": "calendar_month",
            "start": f"2026-{month:02d}-01",
            "end": f"2026-{month + 1:02d}-01",
        },
        "group_by": ["channel"],
    }


def model_dispatch(request):
    context = json.loads(json.loads(request.content)["input"]["messages"][1]["content"])[
        "execution_context"
    ]
    if context["phase"] == "initial":
        decision = {
            "outcome": "plan",
            "clarification": None,
            "steps": [
                {
                    "step_id": "s1",
                    "tool": "query_metrics",
                    "depends_on": [],
                    "request": request_for(9),
                },
                {
                    "step_id": "s2",
                    "tool": "query_metrics",
                    "depends_on": ["s1"],
                    "request": request_for(8),
                },
            ],
        }
    elif context["phase"] == "review" and context["completed_steps"] == ["s1"]:
        decision = {"outcome": "continue", "steps": [], "clarification": None}
    else:
        raise ValueError("unexpected deterministic model phase")
    return httpx2.Response(
        200,
        json={
            "request_id": "stage24-fake-" + context["phase"],
            "usage": {"input_tokens": 100, "output_tokens": 50},
            "output": {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(decision),
                        },
                    }
                ]
            },
        },
    )


class FixedFaultGateway:
    """Per-node wrapper: trusted closure owns the fixed fault, no input toggle."""

    def __init__(self, real, observations):
        self.real, self.observations = real, observations

    @property
    def cleanup_ok(self):
        return self.real.cleanup_ok

    async def __aenter__(self):
        await self.real.__aenter__()
        return self

    async def __aexit__(self, *args):
        return await self.real.__aexit__(*args)

    async def call(self, tool, arguments):
        # Exact approved canonical input, rather than an exposed fault parameter.
        approved = [
            {"request": QueryRequest.model_validate(request_for(month)).model_dump(mode="json")}
            for month in (9, 8)
        ]
        if tool not in {"plan_metrics", "query_metrics"} or arguments not in approved:
            raise ValueError("only fixed acceptance tools and canonical requests are accepted")
        start = arguments["request"]["period"]["start"]
        if tool == "query_metrics" and start == "2026-08-01":
            if [r["tool"] for r in self.observations] != [
                "plan_metrics",
                "query_metrics",
                "plan_metrics",
            ] or any(r["category"] != "success" for r in self.observations):
                raise ValueError("fault requires three successful real MCP calls first")
            reply = CallResult(
                client_call_id=str(uuid4()),
                connection_id=str(uuid4()),
                tool=tool,
                category="tool",
                code=FAULT_CODE,
                dispatched=False,
                uncertain=False,
                retryable=False,
            )
            self.observations.append(
                {"tool": tool, "category": reply.category, "injected": True, "code": reply.code}
            )
            return reply
        reply = await self.real.call(tool, arguments)
        observation = {
            "tool": tool,
            "category": reply.category,
            "code": reply.code,
            "client_call_id": reply.client_call_id,
            "server_call_id": reply.server_call_id,
            "injected": False,
            "data_sha256": digest(reply.data),
        }
        if tool == "query_metrics" and reply.category == "success":
            observation["data"] = reply.data
        self.observations.append(observation)
        return reply


def file_snapshot(root):
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for name in ("reports", "charts")
        for path in sorted((root / name).rglob("*"))
        if path.is_file()
    }


def report_rows(engine):
    with engine.connect() as connection:
        return [
            dict(row)
            for row in connection.execute(
                sa.select(report_artifacts).order_by(report_artifacts.c.report_id)
            ).mappings()
        ]


def validate_failed_result(wrapper, observations, scope):
    result, evidence = wrapper["result"], wrapper["result"]["evidence"]
    assert wrapper["status"] == result["status"] == "failed"
    assert result["answer"] is None and result["error"]["code"] == FAULT_CODE
    assert result["error"]["execution_uncertain"] is False
    assert evidence["completed_steps"] == ["s1"]
    assert set(evidence["result_digests"]) == {"s1"}
    assert len(result["plan"]) == 2 and result["plan"][1]["depends_on"] == ["s1"]
    workflow = evidence["workflow"]
    assert workflow["engine"] == "langgraph" and workflow["checkpointed"] is True
    assert workflow["termination"] == "graph_terminal"
    assert workflow["visited_nodes"] == [
        "plan_initial",
        "select",
        "execute",
        "review",
        "select",
        "execute",
        "failed",
    ]
    assert len(observations) == len(evidence["tool_calls"]) == 4
    assert all(r["server_call_id"] for r in observations[:3])
    assert observations[-1]["injected"] is True
    answer = build_answer(observations[1]["data"], load_catalog(), scope)
    assert answer["totals"]["net_sales"]["value"] == 25000
    assert digest(answer) == evidence["result_digests"]["s1"]
    assert wrapper["budget"]["model_attempts"] == 2
    assert wrapper["budget"]["tool_attempts"] == 4
    return answer


async def report_http(settings, query_id, bearer):
    """Use a real TCP listener with the ordinary app and ordinary reports route."""
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(settings),
            host="127.0.0.1",
            port=port,
            log_config=None,
            access_log=False,
        )
    )
    serving = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(400):
            if server.started:
                break
            if serving.done():
                await serving
                raise RuntimeError("owned report API exited before startup")
            await asyncio.sleep(0.05)
        else:
            raise RuntimeError("owned report API startup timeout")
        async with httpx2.AsyncClient(
            base_url=f"http://127.0.0.1:{port}", timeout=30, trust_env=False
        ) as client:
            response = await client.post(
                f"/api/v1/tasks/{query_id}/reports",
                json={},
                headers={"Authorization": "Bearer " + bearer, "Idempotency-Key": str(uuid4())},
            )
            listing = await client.get(
                f"/api/v1/tasks/{query_id}/reports", headers={"Authorization": "Bearer " + bearer}
            )
            validate_report_contract(
                response.status_code, response.json(), listing.status_code, listing.json()
            )
            return {
                "transport": "real_loopback_tcp",
                "http_status": response.status_code,
                "response": response.json(),
                "report_list_http_status": listing.status_code,
                "report_list": listing.json(),
                "response_has_ready": '"ready"' in response.text,
            }
    finally:
        server.should_exit = True
        await serving
        sock.close()


def validate_report_contract(post_status, post_body, list_status, list_body):
    """The existing source gate rejects publication AND listing of failed jobs."""
    assert post_status == list_status == 409
    assert (
        post_body["error"]["code"] == list_body["error"]["code"] == ("report_source_not_completed")
    )


def immutable_workflow_snapshot(engine, query_id):
    """Hash private durable facts without exporting ciphertext or credentials."""
    facts = {}
    with engine.connect() as connection:
        for table in (analysis_jobs, analysis_operations, analysis_checkpoints):
            rows = [
                dict(row)
                for row in connection.execute(
                    sa.select(table).where(table.c.query_id == query_id)
                ).mappings()
            ]
            encoded = json.dumps(
                sorted(rows, key=lambda row: str(row)),
                sort_keys=True,
                default=str,
                ensure_ascii=False,
            ).encode()
            facts[table.name] = {"count": len(rows), "sha256": hashlib.sha256(encoded).hexdigest()}
        identifiers = sa.select(analysis_operations.c.model_call_id).where(
            analysis_operations.c.query_id == query_id,
            analysis_operations.c.model_call_id.is_not(None),
        )
        rows = [
            dict(row)
            for row in connection.execute(
                sa.select(model_calls).where(model_calls.c.call_id.in_(identifiers))
            ).mappings()
        ]
        encoded = json.dumps(
            sorted(rows, key=lambda row: str(row)), sort_keys=True, default=str, ensure_ascii=False
        ).encode()
        facts[model_calls.name] = {
            "count": len(rows),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }
    return facts


async def collect_existing(root):
    """No workflow start/resume/model/tool: collect this saved terminal task only."""
    settings, urls = load_settings(root)
    settings = settings.model_copy(update={"model_enabled": False})
    source = settings.data_dir / "verification/partial-report24.json"
    raw = source.read_bytes()
    previous = json.loads(raw)
    assert previous["status"] == "failed" and previous["error_type"] == "AssertionError"
    wrapper, observations = previous["workflow"], previous["calls"]
    query_id = UUID(wrapper["query_id"])
    assert query_id == UUID("078927f3-225e-4909-8ff8-f3e6ef4ed7af")
    destination = source.with_name("partial-report24-collected-" + uuid4().hex + ".json")
    report = {
        "status": "collecting",
        "collection_mode": "existing_terminal_task_only",
        "started_at": datetime.now(UTC).isoformat(),
        "workflow": wrapper,
        "calls": observations,
        "real_provider_calls": False,
        "real_supplier_cost_micro_cny": 0,
        "additional_model_calls": 0,
        "additional_tool_calls": 0,
        "model_transport": previous["model_transport"],
        "execution": previous["execution"],
        "original_failed_attempt": {
            "path": str(source),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sources": previous["sources"],
            "status": previous["status"],
            "error_type": previous["error_type"],
        },
        "sources": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (
                Path(__file__),
                ROOT / "tests/test_partial_report24.py",
                ROOT / "src/datapilot/reports/service.py",
                ROOT / "src/datapilot/reports/store.py",
            )
        },
        "original_delta_available": False,
        "delta_method": "fresh before/after snapshots around free repeat HTTP POST+GET; "
        "original in-memory baseline was not persisted",
    }
    engines = {role: engine_for(url) for role, url in urls.items()}
    try:
        for role, engine in engines.items():
            engine._datapilot_auth_mode = "database"
            with engine.connect() as connection:
                actual = connection.exec_driver_sql("SELECT current_database(), current_user").one()
                assert actual == ("datapilot", "datapilot_" + role)
        app, owner = engines["app"], engines["owner"]
        with owner.connect() as connection:
            job = (
                connection.execute(
                    sa.select(
                        analysis_jobs.c.principal_id,
                        analysis_jobs.c.org_id,
                        analysis_jobs.c.scope_sha256,
                    ).where(analysis_jobs.c.query_id == query_id)
                )
                .mappings()
                .one()
            )
            members = IdentityStore(owner)._members(
                connection, principal_id=job["principal_id"], org_id=job["org_id"]
            )
        assert len(members) == 1
        member = members[0]
        scope = TrustedScope.model_validate(member["scope"])
        assert scope.principal_id.startswith("partial24-")
        assert scope.label == "第24课隔离部分失败验证" and scope.org_id == "org_reference"
        assert digest(scope) == job["scope_sha256"] == member["scope_sha256"]
        assert member["username"] == scope.principal_id and member["role"] == "analyst"
        # Issue only this operator-owned test member's session, without resetting
        # its password or changing any grant/task. Existing identity code supplies TTL.
        with app.begin() as connection:
            live = IdentityStore(app)._members(
                connection, principal_id=scope.principal_id, org_id=scope.org_id
            )
            assert len(live) == 1 and live[0]["scope_sha256"] == digest(scope)
            session = IdentityStore(app)._issue(connection, live[0])
        report["collection_auth"] = "owned test subject session via IdentityStore._issue; no reset"
        service = DurablePlanningService(settings, app, store=QueueStore(app))
        assert await service.status(str(query_id), scope) == wrapper
        answer = validate_failed_result(wrapper, observations, scope)
        history = QueryJournal(app).read(str(query_id), scope)
        assert history["status"] == "failed" and history["result"] == wrapper["result"]
        audit = []
        for real_call in observations[:3]:
            events = CallJournal(app).read(real_call["client_call_id"], scope)
            assert {event["phase"] for event in events} == {"started", "finished"}
            finished = next(event for event in events if event["phase"] == "finished")
            assert finished["category"] == "success" and finished["dispatched"] is True
            assert str(finished["server_call_id"]) == real_call["server_call_id"]
            audit.extend(events)
        with app.connect() as connection:
            operations = [
                dict(row)
                for row in connection.execute(
                    sa.select(
                        analysis_operations.c.op_key,
                        analysis_operations.c.kind,
                        analysis_operations.c.status,
                        analysis_operations.c.client_call_id,
                        analysis_operations.c.server_call_id,
                    ).where(analysis_operations.c.query_id == query_id)
                ).mappings()
            ]
            spans = [
                dict(row)
                for row in connection.execute(
                    sa.select(
                        execution_spans.c.kind,
                        execution_spans.c.name,
                        execution_spans.c.status,
                        execution_spans.c.code,
                    ).where(execution_spans.c.query_id == query_id)
                ).mappings()
            ]
        assert len(operations) == 6
        assert {row["op_key"] for row in operations if row["status"] == "failed"} == {
            "tool:s2:query_metrics"
        }
        assert all(row["status"] in {"failed", "succeeded"} for row in operations)
        assert sorted(row["status"] for row in spans if row["name"] == "execute") == [
            "failed",
            "success",
        ]
        assert any(row["name"] == "analysis_attempt" and row["status"] == "failed" for row in spans)
        facts_before = immutable_workflow_snapshot(app, query_id)
        assert facts_before["analysis_checkpoints"]["count"] > 0
        rows_before, files_before = report_rows(app), file_snapshot(settings.data_dir)
        report["http"] = await report_http(
            settings, str(query_id), session.token.get_secret_value()
        )
        rows_after, files_after = report_rows(app), file_snapshot(settings.data_dir)
        facts_after = immutable_workflow_snapshot(app, query_id)
        assert facts_before == facts_after
        assert await service.status(str(query_id), scope) == wrapper
        assert rows_after == rows_before and files_after == files_before
        assert not report["http"]["response_has_ready"]
        assert source.read_bytes() == raw
        report.update(
            status="passed",
            completed_at=datetime.now(UTC).isoformat(),
            first_step_answer=answer,
            query_history=history,
            operations=operations,
            checkpoint_count=facts_before["analysis_checkpoints"]["count"],
            spans=spans,
            client_audit=audit,
            immutable_workflow_before=facts_before,
            immutable_workflow_after=facts_after,
            report_rows_before=len(rows_before),
            report_rows_after=len(rows_after),
            report_rows_delta=0,
            report_files_before=files_before,
            report_files_after=files_after,
            report_files_delta=0,
        )
        write_json(destination, report)
        return {
            "status": "passed",
            "query_id": str(query_id),
            "evidence": str(destination),
            "workflow_reexecuted": False,
            "original_failure_preserved": True,
        }
    except BaseException as error:
        report.update(status="failed", error_type=type(error).__name__)
        write_json(destination, report)
        raise
    finally:
        for engine in engines.values():
            close_recorders(engine)
            engine.dispose()


async def run(root):
    settings, urls = load_settings(root)
    destination = settings.data_dir / "verification/partial-report24.json"
    if destination.exists():
        raise ValueError("preserve previous evidence; experiment cannot overwrite a run")
    engines = {role: engine_for(url) for role, url in urls.items()}
    report = {
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "real_provider_calls": False,
        "real_supplier_cost_micro_cny": 0,
        "model_transport": "deterministic HTTP substitute, NOT a real model",
        "execution": "real LangGraph/PostgresSaver/MCP/PG; direct owned runner, no Redis",
        "sources": {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (
                Path(__file__),
                ROOT / "tests/test_partial_report24.py",
                ROOT / "src/datapilot/recovery/service.py",
                ROOT / "src/datapilot/reports/service.py",
            )
        },
    }
    try:
        identities = {}
        for role, engine in engines.items():
            engine._datapilot_auth_mode = "database"
            with engine.connect() as connection:
                identity = connection.exec_driver_sql(
                    "SELECT current_database(), current_user, inet_server_addr()::text"
                ).one()
                assert identity[0] == "datapilot" and identity[1] == "datapilot_" + role
                identities[role] = {"database": identity[0], "user": identity[1], "port": 55435}
        app, owner = engines["app"], engines["owner"]
        # Refuse the old populated databases even if an operator changed forwarding.
        with app.connect() as connection:
            assert connection.scalar(sa.select(sa.func.count()).select_from(analysis_jobs)) == 0
        report["database_identities"] = identities
        catalog, username = load_catalog(), "partial24-" + secrets.token_hex(8)
        scope = TrustedScope(
            principal_id=username,
            label="第24课隔离部分失败验证",
            org_id="org_reference",
            metric_ids=frozenset(m.id for m in catalog.metrics),
            dimension_ids=frozenset(d.id for d in catalog.dimensions),
        )
        password = secrets.token_urlsafe(36)
        identity = IdentityStore(owner)
        identity.create_organization(scope.org_id, "可复现模拟经营数据")
        identity.create_user(username, password)
        identity.grant(username, scope, "analyst")
        session = IdentityStore(app).login(username, password, scope.org_id)
        observations = []

        def model_factory(config, engine):
            return ModelService(config, engine, transport=httpx2.MockTransport(model_dispatch))

        def gateway_factory(config, current_scope, engine):
            return FixedFaultGateway(create_gateway(config, current_scope, engine), observations)

        store = QueueStore(app)
        service = DurablePlanningService(
            settings, app, store=store, model_factory=model_factory, gateway_factory=gateway_factory
        )
        rows_before, files_before = report_rows(app), file_snapshot(settings.data_dir)
        wrapper = await service.start(
            TaskInput(question=QUESTION, reference_date="2026-10-31"), scope, uuid4()
        )
        report["workflow"] = wrapper
        report["calls"] = observations
        write_json(destination, report)
        answer = validate_failed_result(wrapper, observations, scope)
        query_id = UUID(wrapper["query_id"])
        history = QueryJournal(app).read(str(query_id), scope)
        assert history["status"] == "failed" and history["result"] == wrapper["result"]
        call_journal = CallJournal(app)
        client_audit = []
        for real_call in observations[:3]:
            events = call_journal.read(real_call["client_call_id"], scope)
            assert {event["phase"] for event in events} == {"started", "finished"}
            finished = next(event for event in events if event["phase"] == "finished")
            assert finished["category"] == "success" and finished["dispatched"] is True
            assert str(finished["server_call_id"]) == real_call["server_call_id"]
            client_audit.extend(events)
        with app.connect() as connection:
            operations = [
                dict(r)
                for r in connection.execute(
                    sa.select(
                        analysis_operations.c.op_key,
                        analysis_operations.c.kind,
                        analysis_operations.c.status,
                        analysis_operations.c.client_call_id,
                        analysis_operations.c.server_call_id,
                    ).where(analysis_operations.c.query_id == query_id)
                ).mappings()
            ]
            checkpoints = connection.scalar(
                sa.select(sa.func.count())
                .select_from(analysis_checkpoints)
                .where(analysis_checkpoints.c.query_id == query_id)
            )
            spans = [
                dict(r)
                for r in connection.execute(
                    sa.select(
                        execution_spans.c.kind,
                        execution_spans.c.name,
                        execution_spans.c.status,
                        execution_spans.c.code,
                    ).where(execution_spans.c.query_id == query_id)
                ).mappings()
            ]
        assert checkpoints > 0 and spans
        assert sorted(r["status"] for r in spans if r["name"] == "execute") == ["failed", "success"]
        assert any(r["name"] == "analysis_attempt" and r["status"] == "failed" for r in spans)
        assert len(operations) == 6
        assert {r["op_key"] for r in operations if r["status"] == "failed"} == {
            "tool:s2:query_metrics"
        }
        report["http"] = await report_http(
            settings, str(query_id), session.token.get_secret_value()
        )
        rows_after, files_after = report_rows(app), file_snapshot(settings.data_dir)
        assert rows_after == rows_before and files_after == files_before
        assert not report["http"]["response_has_ready"]
        assert await service.status(str(query_id), scope) == wrapper
        report.update(
            status="passed",
            completed_at=datetime.now(UTC).isoformat(),
            first_step_answer=answer,
            query_history=history,
            operations=operations,
            checkpoint_count=checkpoints,
            spans=spans,
            client_audit=client_audit,
            report_rows_before=len(rows_before),
            report_rows_after=len(rows_after),
            report_rows_delta=0,
            report_files_before=files_before,
            report_files_after=files_after,
            report_files_delta=0,
        )
        write_json(destination, report)
        return {"status": "passed", "query_id": str(query_id), "evidence": str(destination)}
    except BaseException as error:
        report.update(
            status="failed",
            error_type=type(error).__name__,
            failed_at=datetime.now(UTC).isoformat(),
        )
        write_json(destination, report)
        raise
    finally:
        for engine in engines.values():
            close_recorders(engine)
            engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--run", action="store_true")
    modes.add_argument("--collect-existing", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=ACCEPTANCE / "partial-report")
    parser.add_argument(
        "--credentials-file", type=Path, default=ACCEPTANCE / "secrets/db-local.json"
    )
    args = parser.parse_args()
    if args.prepare:
        result = prepare(args.data_dir, args.credentials_file)
    elif args.collect_existing:
        result = asyncio.run(collect_existing(args.data_dir))
    else:
        result = asyncio.run(run(args.data_dir))
    print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()

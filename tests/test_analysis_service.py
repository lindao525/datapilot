"""Single-turn orchestration checks: no database, subprocess or paid model request."""

import inspect
import json
from copy import deepcopy
from datetime import date
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest

from datapilot.analysis.journal import _snapshot
from datapilot.analysis.models import QueryInput
from datapilot.analysis.service import AnalysisService
from datapilot.mcp_client.models import CallResult
from datapilot.model.contracts import MODEL, PRICE_VERSION
from datapilot.model.errors import ModelError
from datapilot.query.policy import POLICY_VERSION, check_query
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query, public_plan

REFERENCE_DATE = date(2026, 10, 23)
PRIVATE_TEXT = "test-private-value-never-return-this"
CANDIDATE_SQL = """
SELECT channel_id AS channel,
       SUM(CASE WHEN kind = 'payment' THEN amount_cents ELSE -amount_cents END) AS net_sales
FROM retail.metric_events
WHERE occurred_at >= CAST('2026-09-01T00:00:00+08:00' AS TIMESTAMPTZ)
  AND occurred_at < CAST('2026-10-01T00:00:00+08:00' AS TIMESTAMPTZ)
GROUP BY channel_id
"""


def selection(metric="net_sales", *, grouped=True):
    return QueryRequest(
        catalog_version=load_catalog().version,
        metrics=[metric],
        period={"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        group_by=["channel"] if grouped else [],
    ).model_dump(mode="json")


def intent(metric="net_sales"):
    return {"outcome": "ready", "query": selection(metric), "sql": None, "clarification": None}


def sql_proposal():
    return {"outcome": "ready", "query": None, "sql": CANDIDATE_SQL, "clarification": None}


def non_ready(outcome="clarify"):
    return {
        "outcome": outcome,
        "query": None,
        "sql": None,
        "clarification": "请明确支付额还是扣除退款后的净销售额。",
    }


def metric_result(arguments, scope):
    """Use the published planner, scope and exact money representation."""
    catalog = load_catalog()
    plan = plan_query(QueryRequest.model_validate(arguments["request"]), scope, catalog)
    public = public_plan(plan, scope, catalog)
    values = {
        "net_sales": {"mall": 8000, "online": 25000, "store": -8000},
        "paid_amount": {"mall": 10000, "online": 30000, "store": 20000},
    }

    def metrics(channel=None):
        return {
            metric: {
                "value": values[metric][channel] if channel else sum(values[metric].values()),
                "unit": "CNY_cent",
                "unavailable_reason": None,
            }
            for metric in plan.request.metrics
        }

    return {
        key: public[key]
        for key in (
            "plan_id",
            "catalog_version",
            "catalog_sha256",
            "scope",
            "selection",
            "warnings",
        )
    } | {
        "totals": metrics(),
        "rows": [
            {"dimensions": {"channel": channel}, "values": metrics(channel)}
            for channel in ("mall", "online", "store")
        ]
        if plan.request.group_by
        else [],
        "row_count": 3 if plan.request.group_by else 0,
        "truncated": False,
        "execution_source": "postgresql_compiled_semantics",
    }


def sql_result(arguments, scope):
    return {
        "fingerprint": check_query(arguments["sql"], scope).fingerprint,
        "policy_version": POLICY_VERSION,
        "scope_sha256": digest(scope),
        "columns": ["channel", "net_sales"],
        # SQL order is allowed to differ from canonical semantic result order.
        "rows": [["store", -8000], ["mall", 8000], ["online", 25000]],
        "row_count": 3,
        "truncated": False,
        "estimates": {},
        "execution_source": "postgresql_sql_gateway",
    }


class MemoryJournal:
    def __init__(self, *, fail=None):
        self.fail = fail
        self.started, self.events, self.finished = [], [], []

    def _fail(self, stage):
        if self.fail == stage:
            raise SemanticError("query_journal_unavailable", "查询追踪暂时不可用", status=503)

    def start(self, scope, **metadata):
        self._fail("start")
        identifier = str(uuid4())
        self.started.append({"query_id": identifier, "scope": scope, **metadata})
        return identifier

    def append(self, identifier, scope, stage, code, *, links=None):
        self._fail("append")
        self.events.append(
            {
                "query_id": identifier,
                "stage": stage,
                "code": code,
                "links": deepcopy(links or {}),
            }
        )

    def finish(self, identifier, scope, result):
        self._fail("finish")
        # Exercise the production payload denylist instead of accepting arbitrary test data.
        self.finished.append(_snapshot(identifier, result))

    def data_batch(self):
        self._fail("batch")
        return {
            "dataset_id": "retail-v1-s20261023-n1000",
            "manifest_sha256": "b" * 64,
            "imported_at": "2026-10-23T00:00:00+00:00",
        }


class ScriptedModel:
    def __init__(self, responses):
        self.responses, self.calls, self.receipts = list(responses), [], []

    def propose(self, question, scope, reference_date, mode, **kwargs):
        self.calls.append(
            {"question": question, "scope": scope, "date": reference_date, "mode": mode, **kwargs}
        )
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        receipt = {
            "model_call_id": str(uuid4()),
            "model": MODEL,
            "price_version": PRICE_VERSION,
            "profile_sha256": "c" * 64,
            "input_tokens": 100,
            "output_tokens": 50,
            "cost_micro_cny": 180,
            "reserved_micro_cny": 106496,
            "settlement": "settled",
            "provider_request_id": "fake-provider-request",
        }
        self.receipts.append(receipt)
        return {"proposal": deepcopy(response), "receipt": receipt}


class ScriptedGateway:
    def __init__(self, scope, *, overrides=None):
        self.scope, self.overrides = scope, overrides or {}
        self.cleanup_ok = True
        self.calls, self.replies, self.entered, self.exited = [], [], 0, 0

    async def __aenter__(self):
        self.entered += 1
        return self

    async def __aexit__(self, *exc):
        self.exited += 1

    async def call(self, tool, arguments):
        self.calls.append((tool, deepcopy(arguments)))
        if tool in self.overrides:
            data = self.overrides[tool]
            if isinstance(data, BaseException):
                raise data
            if callable(data):
                data = data(arguments, self.scope)
            if inspect.isawaitable(data):
                data = await data
            if isinstance(data, CallResult):
                self.replies.append(data)
                return data
        elif tool == "plan_metrics":
            catalog = load_catalog()
            data = public_plan(
                plan_query(QueryRequest.model_validate(arguments["request"]), self.scope, catalog),
                self.scope,
                catalog,
            )
        elif tool == "query_metrics":
            data = metric_result(arguments, self.scope)
        elif tool == "query_sql":
            data = sql_result(arguments, self.scope)
        else:
            raise AssertionError("unexpected tool invocation")
        reply = CallResult(
            client_call_id=str(uuid4()),
            server_call_id=str(uuid4()),
            connection_id=str(uuid4()),
            tool=tool,
            category="success",
            code="ok",
            dispatched=True,
            data=data,
        )
        self.replies.append(reply)
        return reply


class Harness:
    def __init__(
        self, scope, responses=None, *, overrides=None, journal=None, enabled=True, cleanup_ok=True
    ):
        self.scope = scope
        self.model = ScriptedModel(responses if responses is not None else [intent()])
        self.journal = journal or MemoryJournal()
        self.gateways = []
        self.model_constructions = []

        def model_factory(settings, engine):
            self.model_constructions.append((settings, engine))
            return self.model

        def gateway_factory(settings, bound_scope, engine):
            assert bound_scope == self.scope
            gateway = ScriptedGateway(bound_scope, overrides=overrides)
            gateway.cleanup_ok = cleanup_ok
            self.gateways.append(gateway)
            return gateway

        self.service = AnalysisService(
            SimpleNamespace(model_enabled=enabled),
            object(),
            model_factory=model_factory,
            gateway_factory=gateway_factory,
            journal=self.journal,
        )

    def run(self, *, mode="intent", question="2026年9月按渠道统计净销售额。"):
        body = QueryInput(question=question, reference_date=REFERENCE_DATE, mode=mode)
        return anyio.run(self.service.run, body, self.scope)


def test_intent_answer_is_built_from_mcp_not_model_text(gateway_scope):
    harness = Harness(gateway_scope)
    result = harness.run(question=f"问题仅用于模型，不应进入持久化载荷：{PRIVATE_TEXT}")
    assert result["status"] == "completed"
    assert result["answer"]["totals"]["net_sales"]["display"] == "250.00元"
    assert result["answer"]["is_synthetic"] is True
    assert "2026-09-01（含）至2026-10-01（不含）" in result["answer"]["summary"]
    assert result["answer"]["table"]["row_count"] == 3
    assert result["selection"] == selection()
    assert len(harness.model.calls) == 1
    assert harness.model.calls[0]["mode"] == "intent"
    gateway = harness.gateways[0]
    assert [tool for tool, _ in gateway.calls] == ["plan_metrics", "query_metrics"]
    assert gateway.entered == gateway.exited == 1
    assert harness.journal.finished == [result]
    assert result["evidence"]["data_batch"] == harness.journal.data_batch()
    persisted = json.dumps(harness.journal.finished, ensure_ascii=False)
    assert "问题仅用于模型" not in persisted
    assert CANDIDATE_SQL not in persisted
    assert PRIVATE_TEXT not in persisted


def test_sql_mode_cross_checks_both_results_and_records_every_call(gateway_scope):
    harness = Harness(gateway_scope, [intent(), sql_proposal()])
    result = harness.run(mode="sql")
    assert result["status"] == "completed"
    assert [call["mode"] for call in harness.model.calls] == ["intent", "sql"]
    assert harness.model.calls[1]["expected_query"].model_dump(mode="json") == selection()
    gateway = harness.gateways[0]
    assert [tool for tool, _ in gateway.calls] == ["plan_metrics", "query_sql", "query_metrics"]
    evidence = result["evidence"]
    assert (
        evidence["sql_verification"]["fingerprint"]
        == check_query(CANDIDATE_SQL, gateway_scope).fingerprint
    )
    assert evidence["sql_verification"]["shared_database_snapshot"] is False
    assert len(evidence["model_calls"]) == 2
    for actual, receipt in zip(evidence["model_calls"], harness.model.receipts, strict=True):
        assert actual == {key: receipt[key] for key in actual}
        assert actual["cost_micro_cny"] == 180
        assert actual["input_tokens"] == 100 and actual["output_tokens"] == 50
        assert any(
            event["links"].get("model_call_id") == receipt["model_call_id"]
            for event in harness.journal.events
        )
    assert len(evidence["tool_calls"]) == len(gateway.replies)
    for metadata, reply in zip(evidence["tool_calls"], gateway.replies, strict=True):
        assert metadata["client_call_id"] == reply.client_call_id
        assert metadata["server_call_id"] == reply.server_call_id
        assert any(
            event["links"]
            == {"client_call_id": reply.client_call_id, "server_call_id": reply.server_call_id}
            for event in harness.journal.events
        )
    assert "SELECT" not in json.dumps(harness.journal.finished)


@pytest.mark.parametrize(
    "outcome,status", [("clarify", "clarification_required"), ("unsupported", "unsupported")]
)
def test_non_ready_intent_never_opens_gateway(gateway_scope, outcome, status):
    harness = Harness(gateway_scope, [non_ready(outcome)])
    result = harness.run()
    assert result["status"] == status
    assert result["clarification"] == non_ready(outcome)["clarification"]
    assert result["answer"] is None and result["selection"] is None
    assert result["error"] is None
    assert harness.gateways == [] and len(harness.model.calls) == 1
    assert result["evidence"]["tool_calls"] == []
    assert harness.journal.finished == [result]


@pytest.mark.parametrize("outcome", ["clarify", "unsupported"])
def test_sql_non_ready_after_plan_never_executes_data_query(gateway_scope, outcome):
    harness = Harness(gateway_scope, [intent(), non_ready(outcome)])
    result = harness.run(mode="sql")
    assert result["status"] in {"clarification_required", "unsupported"}
    assert result["answer"] is None
    assert len(harness.model.calls) == 2
    assert [name for name, _ in harness.gateways[0].calls] == ["plan_metrics"]
    assert len(result["evidence"]["model_calls"]) == 2


def test_model_failure_retains_ledger_link_without_opening_tools(gateway_scope):
    model_id = str(uuid4())
    harness = Harness(
        gateway_scope,
        [ModelError("model_incomplete", "模型输出未完成", details={"model_call_id": model_id})],
    )
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "model_incomplete"
    assert harness.gateways == [] and len(harness.model.calls) == 1
    assert harness.journal.events == [
        {
            "query_id": result["query_id"],
            "stage": "model_intent",
            "code": "model_incomplete",
            "links": {"model_call_id": model_id},
        }
    ]
    assert harness.journal.finished == [result]


@pytest.mark.parametrize("execution_uncertain", [False, True])
def test_model_failure_preserves_execution_uncertainty(gateway_scope, execution_uncertain):
    model_id = str(uuid4())
    harness = Harness(
        gateway_scope,
        [
            ModelError(
                "model_provider_unavailable",
                "模型服务暂时不可用",
                details={
                    "model_call_id": model_id,
                    "execution_uncertain": execution_uncertain,
                },
            )
        ],
    )
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["execution_uncertain"] is execution_uncertain
    assert result["error"]["stage"] == "model_intent"
    assert harness.journal.events[0]["links"] == {"model_call_id": model_id}
    assert harness.journal.finished == [result]
    assert harness.gateways == [] and len(harness.model.calls) == 1


@pytest.mark.parametrize(
    "category,dispatched,uncertain",
    [
        ("timeout", True, True),
        ("transport", True, True),
        ("protocol", True, True),
        ("identity", True, True),
        ("contract", True, True),
        ("tool", True, False),
        ("validation", False, False),
    ],
)
def test_tool_failure_does_not_retry_or_deliver_answer(
    gateway_scope, category, dispatched, uncertain
):
    reply = CallResult(
        client_call_id=str(uuid4()),
        connection_id=str(uuid4()),
        tool="query_metrics",
        category=category,
        code="test_tool_failure",
        dispatched=dispatched,
        uncertain=category in {"identity", "contract"},
        details={"unsafe_exception": PRIVATE_TEXT},
    )
    harness = Harness(gateway_scope, overrides={"query_metrics": reply})
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"] == {
        "code": "test_tool_failure",
        "message": "受控工具未返回可交付的结果，本次查询已停止",
        "stage": "query_metrics",
        "execution_uncertain": uncertain,
    }
    assert [name for name, _ in harness.gateways[0].calls] == ["plan_metrics", "query_metrics"]
    assert len(harness.model.calls) == 1
    assert result["evidence"]["tool_calls"][-1]["client_call_id"] == reply.client_call_id
    assert result["evidence"]["tool_calls"][-1]["uncertain"] is reply.uncertain
    assert PRIVATE_TEXT not in json.dumps(harness.journal.finished)


def test_incorrect_sql_business_value_cannot_be_delivered(gateway_scope):
    def wrong_net(arguments, scope):
        result = sql_result(arguments, scope)
        result["rows"][0][1] = 20000  # Deliberately uses a different business formula.
        return result

    harness = Harness(gateway_scope, [intent(), sql_proposal()], overrides={"query_sql": wrong_net})
    result = harness.run(mode="sql")
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "query_result_mismatch"
    assert [name for name, _ in harness.gateways[0].calls] == [
        "plan_metrics",
        "query_sql",
        "query_metrics",
    ]
    assert len(harness.model.calls) == 2
    assert "sql_verification" not in result["evidence"]


def test_remote_plan_mismatch_stops_before_sql_model_or_data_query(gateway_scope):
    def wrong_plan(arguments, scope):
        catalog = load_catalog()
        plan = plan_query(QueryRequest.model_validate(arguments["request"]), scope, catalog)
        return public_plan(plan, scope, catalog) | {"plan_id": "0" * 64}

    harness = Harness(
        gateway_scope, [intent(), sql_proposal()], overrides={"plan_metrics": wrong_plan}
    )
    result = harness.run(mode="sql")
    assert result["error"]["code"] == "query_plan_mismatch"
    assert result["answer"] is None
    assert len(harness.model.calls) == 1
    assert [name for name, _ in harness.gateways[0].calls] == ["plan_metrics"]


def test_model_metric_alias_is_normalized_before_mcp_and_second_model_call(gateway_scope):
    proposal = intent()
    proposal["query"]["metrics"] = ["净销售额"]
    harness = Harness(gateway_scope, [proposal, sql_proposal()])
    result = harness.run(mode="sql")
    assert result["status"] == "completed"
    assert result["selection"]["metrics"] == ["net_sales"]
    assert harness.model.calls[1]["expected_query"].metrics == ("net_sales",)
    metric_calls = [
        arguments
        for name, arguments in harness.gateways[0].calls
        if name in {"plan_metrics", "query_metrics"}
    ]
    assert len(metric_calls) == 2
    assert all(arguments["request"]["metrics"] == ["net_sales"] for arguments in metric_calls)


def test_query_result_with_different_plan_id_is_not_delivered(gateway_scope):
    def other_plan(arguments, scope):
        return metric_result(arguments, scope) | {"plan_id": "0" * 64}

    harness = Harness(gateway_scope, overrides={"query_metrics": other_plan})
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "query_plan_mismatch"
    assert result["error"]["stage"] == "query_metrics"
    assert len(harness.model.calls) == 1
    assert len(harness.gateways[0].calls) == 2


def test_gateway_cleanup_failure_prevents_answer_delivery(gateway_scope):
    harness = Harness(gateway_scope, cleanup_ok=False)
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "query_cleanup_failed"
    assert harness.gateways[0].exited == 1
    assert len(result["evidence"]["tool_calls"]) == 2
    assert harness.journal.finished == [result]


def test_model_selected_metric_is_checked_against_current_scope(gateway_scope):
    limited = gateway_scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
    harness = Harness(limited, [intent("net_sales")])
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "metric_not_available"
    assert harness.gateways == []


def test_sql_permission_is_rejected_before_model_or_query_journal(gateway_scope):
    limited = gateway_scope.model_copy(update={"metric_ids": frozenset({"net_sales"})})
    harness = Harness(limited)
    with pytest.raises(SemanticError) as error:
        harness.run(mode="sql")
    assert error.value.status == 403 and error.value.code == "sql_access_not_granted"
    assert harness.model.calls == [] and harness.model_constructions == []
    assert harness.gateways == [] and harness.journal.started == []


def test_disabled_model_stops_before_journal_and_construction(gateway_scope):
    harness = Harness(gateway_scope, enabled=False)
    with pytest.raises(SemanticError) as error:
        harness.run()
    assert error.value.status == 503 and error.value.code == "model_not_enabled"
    assert harness.model_constructions == [] and harness.journal.started == []


def test_separate_queries_keep_distinct_selection_receipts_and_event_metadata(gateway_scope):
    harness = Harness(gateway_scope, [intent("net_sales"), intent("paid_amount")])
    first = harness.run(question="九月净销售额按渠道")
    second = harness.run(question="九月支付金额按渠道")
    assert first["status"] == second["status"] == "completed"
    assert first["query_id"] != second["query_id"]
    assert first["selection"]["metrics"] == ["net_sales"]
    assert second["selection"]["metrics"] == ["paid_amount"]
    assert first["answer"]["totals"]["net_sales"]["display_value"] == "250.00"
    assert second["answer"]["totals"]["paid_amount"]["display_value"] == "600.00"
    assert (
        harness.journal.started[0]["request_sha256"] != harness.journal.started[1]["request_sha256"]
    )
    for result, receipt in zip([first, second], harness.model.receipts, strict=True):
        model_events = [
            event
            for event in harness.journal.events
            if event["query_id"] == result["query_id"] and event["stage"] == "model_intent"
        ]
        assert len(model_events) == 1
        assert model_events[0]["links"] == {"model_call_id": receipt["model_call_id"]}
    assert harness.journal.finished == [first, second]


@pytest.mark.parametrize("failure", ["start", "append", "finish", "batch"])
def test_journal_failure_never_returns_success(gateway_scope, failure):
    harness = Harness(gateway_scope, journal=MemoryJournal(fail=failure))
    if failure in {"start", "finish"}:
        with pytest.raises(SemanticError) as error:
            harness.run()
        assert error.value.code == "query_journal_unavailable"
        assert harness.journal.finished == []
    else:
        result = harness.run()
        assert result["status"] == "failed" and result["answer"] is None
        assert result["error"]["code"] == "query_journal_unavailable"
        assert harness.journal.finished == [result]


@pytest.mark.parametrize("where", ["model", "plan_metrics", "query_metrics"])
def test_unknown_exception_is_sanitized_and_not_automatically_retried(gateway_scope, where):
    failure = RuntimeError(PRIVATE_TEXT)
    harness = Harness(
        gateway_scope,
        [failure] if where == "model" else [intent()],
        overrides={} if where == "model" else {where: failure},
    )
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "analysis_failed"
    assert PRIVATE_TEXT not in json.dumps(result)
    assert PRIVATE_TEXT not in json.dumps(harness.journal.finished)
    assert len(harness.model.calls) == 1
    if harness.gateways:
        assert sum(tool == where for tool, _ in harness.gateways[0].calls) == 1


def test_cancellation_shields_terminal_journal_and_reraises_cancellation(gateway_scope):
    async def scenario():
        waiting = anyio.Event()

        async def waiting_query(arguments, scope):
            waiting.set()
            await anyio.sleep_forever()

        harness = Harness(gateway_scope, overrides={"query_metrics": waiting_query})
        cancelled = []

        async def run():
            try:
                await harness.service.run(
                    QueryInput(question="九月按渠道净销售额", reference_date=REFERENCE_DATE),
                    gateway_scope,
                )
            except anyio.get_cancelled_exc_class():
                cancelled.append(True)

        with anyio.fail_after(5):
            async with anyio.create_task_group() as group:
                group.start_soon(run)
                await waiting.wait()
                group.cancel_scope.cancel()
        assert cancelled == [True]
        assert len(harness.journal.finished) == 1
        terminal = harness.journal.finished[0]
        assert terminal["status"] == "cancelled" and terminal["answer"] is None
        assert terminal["error"]["code"] == "analysis_cancelled"
        assert terminal["error"]["stage"] == "query_metrics"
        assert terminal["error"]["execution_uncertain"] is True
        assert len(harness.model.calls) == 1
        assert harness.gateways[0].exited == 1

    anyio.run(scenario)


def test_cancellation_at_gateway_exit_cannot_skip_final_journal(gateway_scope, monkeypatch):
    async def scenario():
        returned = []
        harness = Harness(gateway_scope)
        with anyio.fail_after(5):
            with anyio.CancelScope() as cancellation:

                async def cancel_on_exit(gateway, *exc):
                    gateway.exited += 1
                    # No checkpoint follows: cancellation becomes visible at the final
                    # journal await, after the coordinator's main try has already ended.
                    cancellation.cancel()

                monkeypatch.setattr(ScriptedGateway, "__aexit__", cancel_on_exit)
                returned.append(
                    await harness.service.run(
                        QueryInput(question="九月按渠道净销售额", reference_date=REFERENCE_DATE),
                        gateway_scope,
                    )
                )
        assert cancellation.cancel_called
        assert harness.gateways[0].exited == 1
        assert len(harness.journal.finished) == 1
        terminal = harness.journal.finished[0]
        assert terminal["query_id"] == harness.journal.started[0]["query_id"]
        assert terminal["status"] in {"completed", "cancelled"}
        if returned:
            assert returned == [terminal]
        assert len(harness.model.calls) == 1

    anyio.run(scenario)

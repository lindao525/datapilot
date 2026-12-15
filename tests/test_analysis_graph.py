"""Execute the actual LangGraph topology with local, deterministic dependencies."""

import json
from threading import Event, Timer
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, ValidationError
from test_analysis_service import (
    CANDIDATE_SQL,
    PRIVATE_TEXT,
    REFERENCE_DATE,
    Harness,
    MemoryJournal,
    ScriptedGateway,
    ScriptedModel,
    intent,
    non_ready,
    sql_proposal,
    sql_result,
)

from datapilot.analysis.graph import (
    CHILD_NODE_NAMES,
    PARENT_NODE_NAMES,
    _child_workflow,
    get_workflow,
    topology,
)
from datapilot.analysis.models import QueryInput
from datapilot.analysis.runtime import QueryRuntime
from datapilot.analysis.service import AnalysisService, public_result
from datapilot.analysis.state import ExecutionContext, GraphState
from datapilot.model.errors import ModelError
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog

INTENT_VISITS = [
    "model_intent",
    "normalize",
    "tools",
    "semantic_plan",
    "query_metrics",
    "answer",
    "completed",
]
SQL_VISITS = [
    "model_intent",
    "normalize",
    "tools",
    "semantic_plan",
    "model_sql",
    "query_sql",
    "query_metrics",
    "answer",
    "completed",
]


def initial_state(trusted_scope, **patch):
    catalog = load_catalog()
    return GraphState.model_validate(
        {
            "query_id": str(uuid4()),
            "mode": "intent",
            "scope_sha256": digest(trusted_scope),
            "catalog_sha256": PUBLISHED_SHA256[catalog.version],
        }
        | patch
    )


def visited(result):
    return result["evidence"]["workflow"]["visited_nodes"]


def test_compiled_topology_is_explicit_nested_conditional_and_checkpoint_free():
    parent, child = get_workflow(), _child_workflow()
    assert parent is get_workflow() and child is _child_workflow()
    assert parent.checkpointer is child.checkpointer is None
    for graph, expected in ((parent, PARENT_NODE_NAMES), (child, CHILD_NODE_NAMES)):
        description = graph.get_graph()
        assert set(description.nodes) == {START, END, *expected}
        assert len(expected) > 1
        assert any(edge.conditional for edge in description.edges)
        assert all(graph.nodes[node].retry_policy is None for node in expected)
    parent_edges = parent.get_graph().edges
    child_edges = child.get_graph().edges
    assert any(
        edge.source == "model_intent" and edge.target == "clarification" for edge in parent_edges
    )
    assert any(
        edge.source == "semantic_plan" and edge.target == "model_sql" for edge in child_edges
    )
    assert any(
        edge.source == "semantic_plan" and edge.target == "query_metrics" for edge in child_edges
    )
    diagram = topology()
    assert diagram["parent_mermaid"] == parent.get_graph().draw_mermaid()
    assert diagram["child_mermaid"] == child.get_graph().draw_mermaid()


@pytest.mark.parametrize("mode,expected", [("intent", INTENT_VISITS), ("sql", SQL_VISITS)])
def test_real_compiled_graph_visits_business_nodes_in_order(gateway_scope, mode, expected):
    harness = Harness(gateway_scope, [intent(), sql_proposal()])
    result = harness.run(mode=mode)
    workflow = result["evidence"]["workflow"]
    assert result["status"] == "completed"
    assert visited(result) == expected
    assert workflow == {
        "engine": "langgraph",
        "version": topology()["graph_version"],
        "visited_nodes": expected,
        "step_count": len(expected),
        "terminal": "completed",
        "termination": "graph_terminal",
        "checkpointed": False,
    }
    assert result["answer"]["totals"]["net_sales"]["display"] == "250.00元"
    assert result["evidence"]["model_call_refs"] == [
        receipt["model_call_id"] for receipt in harness.model.receipts
    ]
    assert len(harness.journal.finished) == 1


@pytest.mark.parametrize(
    "outcome,terminal", [("clarify", "clarification"), ("unsupported", "unsupported")]
)
def test_intent_short_circuit_has_only_two_actual_nodes(gateway_scope, outcome, terminal):
    harness = Harness(gateway_scope, [non_ready(outcome)])
    result = harness.run()
    assert visited(result) == ["model_intent", terminal]
    assert harness.gateways == []
    assert len(harness.model.calls) == 1
    assert result["answer"] is None


def test_failed_plan_stops_child_before_second_model_request(gateway_scope):
    harness = Harness(
        gateway_scope,
        [intent(), sql_proposal()],
        overrides={"plan_metrics": RuntimeError(PRIVATE_TEXT)},
    )
    result = harness.run(mode="sql")
    assert visited(result) == ["model_intent", "normalize", "tools", "semantic_plan", "failed"]
    assert [tool for tool, _ in harness.gateways[0].calls] == ["plan_metrics"]
    assert len(harness.model.calls) == 1
    assert result["answer"] is None and result["status"] == "failed"
    assert PRIVATE_TEXT not in json.dumps(result)


@pytest.mark.parametrize(
    "outcome,terminal", [("clarify", "clarification"), ("unsupported", "unsupported")]
)
def test_sql_short_circuit_after_plan_does_not_visit_query_nodes(gateway_scope, outcome, terminal):
    harness = Harness(gateway_scope, [intent(), non_ready(outcome)])
    result = harness.run(mode="sql")
    assert visited(result) == [
        "model_intent",
        "normalize",
        "tools",
        "semantic_plan",
        "model_sql",
        terminal,
    ]
    assert [tool for tool, _ in harness.gateways[0].calls] == ["plan_metrics"]
    assert len(harness.model.calls) == 2 and result["answer"] is None


def test_sql_mismatch_visits_validation_node_and_only_failed_terminal(gateway_scope):
    def mismatch(arguments, scope):
        data = sql_result(arguments, scope)
        data["rows"][0][1] = 123456
        return data

    harness = Harness(gateway_scope, [intent(), sql_proposal()], overrides={"query_sql": mismatch})
    result = harness.run(mode="sql")
    assert visited(result) == SQL_VISITS[:-1] + ["failed"]
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "query_result_mismatch"
    assert "completed" not in visited(result)
    assert len(harness.model.calls) == 2 and len(harness.gateways[0].calls) == 3


@pytest.mark.parametrize(
    "patch",
    [
        {"question": "not serialized"},
        {"engine": object()},
        {"scope": {}},
        {"gateway": object()},
        {"query_id": "not-a-uuid"},
        {"query_id": "A5A90212-186D-4673-B914-914FDB7B483E"},
        {"query_id": 123},
        {"scope_sha256": "A" * 64},
        {"scope_sha256": "a" * 63},
        {"catalog_sha256": "g" * 64},
        {"mode": "arbitrary_sql"},
        {"status": "done"},
        {"visited": ["cancelled"]},
        {"visited": ["model_intent"] * 17},
        {"candidate_sql": "s" * 8193},
        {"model_calls": [{}] * 3},
        {"tool_calls": [{}] * 4},
        {"semantic_data": {"object": object()}},
        {"semantic_data": {"set": {1, 2}}},
        {"semantic_data": {"number": float("nan")}},
        {"sql_data": {"number": float("inf")}},
        {"answer": {"large": "字" * 350000}},
        {"proposal": sql_proposal()},
        {"selection": {"unknown": True}},
    ],
    ids=[
        "question-extra",
        "engine-extra",
        "scope-extra",
        "gateway-extra",
        "uuid-invalid",
        "uuid-not-canonical",
        "uuid-type",
        "hash-uppercase",
        "hash-short",
        "hash-invalid",
        "mode",
        "status",
        "unknown-node",
        "visit-limit",
        "sql-limit",
        "model-call-limit",
        "tool-call-limit",
        "non-json-object",
        "non-json-set",
        "nan",
        "infinity",
        "byte-limit",
        "sql-proposal-in-intent-slot",
        "invalid-query-selection",
    ],
)
def test_state_rejects_invalid_extra_non_json_and_unbounded_values(gateway_scope, patch):
    with pytest.raises(ValidationError):
        initial_state(gateway_scope, **patch)


def test_state_is_frozen_json_serializable_and_revalidates_instances(gateway_scope):
    state = initial_state(gateway_scope, proposal=intent())
    with pytest.raises(ValidationError):
        state.mode = "sql"
    encoded = json.dumps(state.model_dump(mode="json"), allow_nan=False)
    assert GraphState.model_validate_json(encoded) == state
    corrupted = state.model_copy(update={"scope_sha256": "bad"})
    with pytest.raises(ValidationError):
        GraphState.model_validate(corrupted)


def test_public_state_schema_excludes_trusted_context_and_question():
    for schema in (
        GraphState.model_json_schema(),
        get_workflow().get_input_jsonschema(),
        _child_workflow().get_input_jsonschema(),
    ):
        fields = schema["properties"]
        assert not (
            {
                "question",
                "scope",
                "settings",
                "engine",
                "runtime",
                "gateway",
                "journal",
                "api_key",
                "secret",
            }
            & fields.keys()
        )
        assert schema["additionalProperties"] is False
    assert set(ExecutionContext.__dataclass_fields__) == {"runtime"}


def test_public_result_omits_transient_candidate_and_raw_tool_data(gateway_scope):
    state = initial_state(
        gateway_scope,
        proposal=intent(),
        candidate_sql=CANDIDATE_SQL,
        semantic_data={"private_semantic": PRIVATE_TEXT},
        sql_data={"private_sql": PRIVATE_TEXT},
    )
    result = public_result(state)
    assert not {"proposal", "candidate_sql", "semantic_data", "sql_data"} & result.keys()
    text = json.dumps(result)
    assert PRIVATE_TEXT not in text and "SELECT" not in text


def test_pydantic_graph_output_needs_project_boundary_validation():
    class ExampleState(BaseModel):
        value: int

    graph = StateGraph(ExampleState)
    graph.add_node("bad_output", lambda state: {"value": "not an integer"})
    graph.add_edge(START, "bad_output")
    graph.add_edge("bad_output", END)
    raw = graph.compile(checkpointer=None).invoke({"value": 1}, config={"callbacks": []})
    assert raw == {"value": "not an integer"}
    with pytest.raises(ValidationError):
        ExampleState.model_validate(raw)


@pytest.mark.parametrize(
    "bad_output", [{"unknown": 1}, {"query_id": "bad"}, ["not", "state"], None]
)
def test_project_node_wrapper_rejects_invalid_runtime_dictionary(gateway_scope, bad_output):
    class BrokenRuntime:
        async def step(self, name, state):
            assert name == "model_intent"
            return bad_output

    async def run():
        await get_workflow().ainvoke(
            initial_state(gateway_scope).model_dump(mode="python"),
            context=ExecutionContext(runtime=BrokenRuntime()),
            config={"callbacks": []},
        )

    with pytest.raises(ValidationError):
        anyio.run(run)


@pytest.mark.parametrize("bad_context", [None, {}, SimpleNamespace(runtime=object())])
def test_compiled_graph_requires_explicit_trusted_execution_context(gateway_scope, bad_context):
    async def run():
        await get_workflow().ainvoke(
            initial_state(gateway_scope).model_dump(mode="python"),
            context=bad_context,
            config={"callbacks": []},
        )

    with pytest.raises(TypeError):
        anyio.run(run)


def test_gateway_resource_owner_is_parent_task_while_child_nodes_have_their_own_tasks(
    gateway_scope,
):
    gateways = []

    class TaskOwnedGateway(ScriptedGateway):
        async def __aenter__(self):
            self.owner = anyio.get_current_task().id
            self.call_tasks = []
            return await super().__aenter__()

        async def __aexit__(self, *exc):
            assert anyio.get_current_task().id == self.owner
            await super().__aexit__(*exc)

        async def call(self, tool, arguments):
            current = anyio.get_current_task().id
            assert current != self.owner
            self.call_tasks.append(current)
            return await super().call(tool, arguments)

    def gateway_factory(settings, scope, engine):
        gateway = TaskOwnedGateway(scope)
        gateways.append(gateway)
        return gateway

    harness = Harness(gateway_scope, [intent(), sql_proposal()])
    harness.service.gateway_factory = gateway_factory
    result = harness.run(mode="sql")
    assert result["status"] == "completed" and visited(result) == SQL_VISITS
    gateway = gateways[0]
    assert gateway.entered == gateway.exited == 1 and len(gateway.call_tasks) == 3
    # Node tasks can finish sequentially and the runtime may reuse their IDs.
    assert all(task != gateway.owner for task in gateway.call_tasks)


def test_cached_workflow_keeps_two_concurrent_runs_and_scopes_separate(gateway_scope):
    second_scope = gateway_scope.model_copy(
        update={"principal_id": "second-principal", "org_id": "org_second", "label": "另一模拟组织"}
    )

    async def scenario():
        both_queries = anyio.Event()
        reached, gateways, models, results = [], [], [], {}
        journal = MemoryJournal()

        async def wait_for_peer(arguments, scope):
            from test_analysis_service import metric_result

            reached.append(scope.principal_id)
            if len(reached) == 2:
                both_queries.set()
            await both_queries.wait()
            return metric_result(arguments, scope)

        def gateway_factory(settings, scope, engine):
            gateway = ScriptedGateway(scope, overrides={"query_metrics": wait_for_peer})
            gateways.append(gateway)
            return gateway

        class PerRequestModel(ScriptedModel):
            def propose(self, question, scope, reference_date, mode, **kwargs):
                self.responses = [intent("paid_amount" if "支付" in question else "net_sales")]
                return super().propose(question, scope, reference_date, mode, **kwargs)

        def model_factory(settings, engine):
            model = PerRequestModel([])
            models.append(model)
            return model

        service = AnalysisService(
            SimpleNamespace(model_enabled=True),
            object(),
            model_factory=model_factory,
            gateway_factory=gateway_factory,
            journal=journal,
        )

        async def run(name, scope, question):
            results[name] = await service.run(
                QueryInput(question=question, reference_date=REFERENCE_DATE), scope
            )

        graph = get_workflow()
        with anyio.fail_after(10):
            async with anyio.create_task_group() as group:
                group.start_soon(run, "net", gateway_scope, "九月净销售额")
                group.start_soon(run, "paid", second_scope, "九月支付金额")
        assert get_workflow() is graph
        assert len(models) == len(gateways) == len(journal.finished) == 2
        assert len({item["query_id"] for item in results.values()}) == 2
        for name, scope, metric, display in (
            ("net", gateway_scope, "net_sales", "250.00"),
            ("paid", second_scope, "paid_amount", "600.00"),
        ):
            result = results[name]
            model = next(model for model in models if model.calls[0]["scope"] == scope)
            gateway = next(gateway for gateway in gateways if gateway.scope == scope)
            assert visited(result) == INTENT_VISITS
            assert result["selection"]["metrics"] == [metric]
            assert result["answer"]["scope"] == {"label": scope.label}
            assert result["answer"]["totals"][metric]["display_value"] == display
            assert (
                result["evidence"]["model_calls"][0]["model_call_id"]
                == model.receipts[0]["model_call_id"]
            )
            assert [entry["client_call_id"] for entry in result["evidence"]["tool_calls"]] == [
                reply.client_call_id for reply in gateway.replies
            ]
            events = [event for event in journal.events if event["query_id"] == result["query_id"]]
            assert events[0]["links"]["model_call_id"] == model.receipts[0]["model_call_id"]
            assert gateway.entered == gateway.exited == 1
        assert {
            call["model_call_id"] for call in results["net"]["evidence"]["model_calls"]
        }.isdisjoint({call["model_call_id"] for call in results["paid"]["evidence"]["model_calls"]})

    anyio.run(scenario)


def test_external_cancellation_retains_actual_started_visits_and_shielded_single_finish(
    gateway_scope,
):
    async def scenario():
        waiting = anyio.Event()

        async def wait(arguments, scope):
            waiting.set()
            await anyio.sleep_forever()

        harness = Harness(gateway_scope, overrides={"query_metrics": wait})
        cancelled = []

        async def run():
            try:
                await harness.service.run(
                    QueryInput(question="九月净销售额", reference_date=REFERENCE_DATE),
                    gateway_scope,
                )
            except anyio.get_cancelled_exc_class():
                cancelled.append(True)

        with anyio.fail_after(5):
            async with anyio.create_task_group() as group:
                group.start_soon(run)
                await waiting.wait()
                group.cancel_scope.cancel()
        assert cancelled == [True] and len(harness.journal.finished) == 1
        result = harness.journal.finished[0]
        assert visited(result) == INTENT_VISITS[:5]
        assert "cancelled" not in visited(result) and "failed" not in visited(result)
        workflow = result["evidence"]["workflow"]
        assert (
            workflow["termination"] == "external_cancellation"
            and workflow["terminal"] == "cancelled"
        )
        assert result["answer"] is None and result["error"]["stage"] == "query_metrics"
        assert result["error"]["execution_uncertain"] is True
        assert len(harness.model.calls) == 1
        assert harness.gateways[0].entered == harness.gateways[0].exited == 1

    anyio.run(scenario)


@pytest.mark.parametrize(
    "field,value",
    [
        ("query_id", str(uuid4())),
        ("scope_sha256", "0" * 64),
        ("catalog_sha256", "0" * 64),
        ("mode", "sql"),
    ],
)
def test_node_identity_tampering_cannot_change_runtime_or_reach_tools(
    gateway_scope, monkeypatch, field, value
):
    original = QueryRuntime._perform

    async def corrupted(self, node, state):
        patch = await original(self, node, state)
        return patch | {field: value} if node == "normalize" else patch

    monkeypatch.setattr(QueryRuntime, "_perform", corrupted)
    harness = Harness(gateway_scope)
    result = harness.run()
    assert result["status"] == "failed" and result["error"]["code"] == "graph_context_mismatch"
    assert result["query_id"] == harness.journal.started[0]["query_id"]
    assert result["mode"] == "intent"
    assert visited(result) == ["model_intent", "normalize", "failed"]
    assert harness.gateways == [] and len(harness.model.calls) == 1
    assert harness.journal.finished == [result]


@pytest.mark.parametrize(
    "where", ["model_intent", "model_sql", "plan_metrics", "query_sql", "query_metrics"]
)
def test_actual_graph_does_not_implicitly_retry_model_or_tool_failures(gateway_scope, where):
    failure = (
        ModelError("model_provider_unavailable", "测试服务不可用")
        if where.startswith("model_")
        else RuntimeError(PRIVATE_TEXT)
    )
    responses = (
        [failure]
        if where == "model_intent"
        else [intent(), failure if where == "model_sql" else sql_proposal()]
    )
    overrides = {} if where.startswith("model_") else {where: failure}
    harness = Harness(gateway_scope, responses, overrides=overrides)
    result = harness.run(mode="sql")
    assert result["status"] == "failed" and result["answer"] is None
    assert visited(result).count("semantic_plan" if where == "plan_metrics" else where) == 1
    assert visited(result)[-1] == "failed"
    assert len(harness.model.calls) == (1 if where in {"model_intent", "plan_metrics"} else 2)
    if harness.gateways:
        assert sum(tool == where for tool, _ in harness.gateways[0].calls) == (
            0 if where.startswith("model_") else 1
        )
    assert PRIVATE_TEXT not in json.dumps(result)


def test_cancellation_before_failed_model_event_keeps_known_call_reference(
    gateway_scope, monkeypatch
):
    identifier = str(uuid4())
    original_event = QueryRuntime._event

    async def scenario():
        failure = ModelError(
            "model_incomplete",
            "模型输出未完成",
            details={"model_call_id": identifier, "execution_uncertain": True},
        )
        harness = Harness(gateway_scope, [failure])
        event_attempts, cancelled = [], []

        async def cancel_before_event(runtime, code="ok", **links):
            event_attempts.append(code)
            assert code == "model_incomplete"
            assert links == {"model_call_id": identifier}
            # The UUID must already be retained before the first cancellable await.
            assert runtime.model_call_refs == [identifier]
            cancellation.cancel()
            await anyio.lowlevel.checkpoint()
            await original_event(runtime, code, **links)

        monkeypatch.setattr(QueryRuntime, "_event", cancel_before_event)
        with anyio.fail_after(5):
            with anyio.CancelScope() as cancellation:
                try:
                    await harness.service.run(
                        QueryInput(question="九月净销售额", reference_date=REFERENCE_DATE),
                        gateway_scope,
                    )
                except anyio.get_cancelled_exc_class():
                    cancelled.append(True)
                    raise
        assert cancellation.cancel_called and cancelled == [True]
        assert event_attempts == ["model_incomplete"]
        assert len(harness.model.calls) == 1 and harness.gateways == []
        assert len(harness.journal.finished) == 1
        result = harness.journal.finished[0]
        assert result["status"] == "cancelled" and result["answer"] is None
        assert result["evidence"]["model_call_refs"] == [identifier]
        assert result["evidence"]["model_calls"] == []
        assert result["evidence"]["tool_calls"] == []
        assert result["evidence"]["workflow"]["termination"] == "external_cancellation"
        assert visited(result) == ["model_intent"]

    anyio.run(scenario)


def test_graph_cancellation_unwinds_real_stdio_sdk_in_its_owner_task(tmp_path, gateway_scope):
    """Use a real hanging MCP peer, without a database or paid model request."""
    from test_mcp_client import MemoryJournal as ToolMemoryJournal
    from test_mcp_client import parameters

    from datapilot.mcp_client.client import ManagedMCPClient

    async def scenario():
        tool_journal = ToolMemoryJournal()
        harness = Harness(gateway_scope, [intent()])

        def gateway_factory(settings, scope, engine):
            gateway = ManagedMCPClient(
                parameters(tmp_path, scope, "hang"),
                scope,
                tool_journal,
                tmp_path / "logs",
            )
            harness.gateways.append(gateway)
            return gateway

        harness.service.gateway_factory = gateway_factory
        marker = tmp_path / "dispatches.jsonl"
        cancelled, returned = [], []
        run_done = anyio.Event()

        async def run():
            try:
                returned.append(
                    await harness.service.run(
                        QueryInput(question="九月净销售额", reference_date=REFERENCE_DATE),
                        gateway_scope,
                    )
                )
            except anyio.get_cancelled_exc_class():
                cancelled.append(True)
            finally:
                run_done.set()

        # Wait for observed dispatch, rather than depending on cold process startup speed.
        with anyio.fail_after(60):
            async with anyio.create_task_group() as group:
                group.start_soon(run)
                while not marker.exists() or not marker.read_text(encoding="utf-8").strip():
                    assert not run_done.is_set(), {
                        "errors": [result["error"] for result in returned],
                        "bootstrap": [
                            {
                                "failure_kind": gateway.bootstrap_failure_kind,
                                "elapsed_ms": gateway.bootstrap_elapsed_ms,
                            }
                            for gateway in harness.gateways
                        ],
                    }
                    await anyio.sleep(0.025)
                group.cancel_scope.cancel()
        assert cancelled == [True]
        assert len(harness.model.calls) == 1 and len(harness.gateways) == 1
        gateway = harness.gateways[0]
        assert gateway.state == "closed" and gateway.cleanup_ok
        assert len(harness.journal.finished) == 1
        result = harness.journal.finished[0]
        assert result["status"] == "cancelled" and result["answer"] is None
        assert result["evidence"]["workflow"]["termination"] == "external_cancellation"
        assert visited(result) == ["model_intent", "normalize", "tools", "semantic_plan"]
        assert "cancelled" not in visited(result)
        dispatches = [json.loads(line) for line in marker.read_text(encoding="utf-8").splitlines()]
        assert len(dispatches) == 1 and dispatches[0]["tool"] == "plan_metrics"
        terminal = tool_journal.events[-1]
        assert terminal["phase"] == "finished" and terminal["category"] == "cancelled"
        assert terminal["code"] == "call_cancelled" and terminal["uncertain"]
        assert terminal["tool"] == "plan_metrics" and terminal["dispatched"]
        assert str(terminal["client_call_id"]) == dispatches[0]["client_call_id"]
        assert len(tool_journal.events) == 4  # One catalog check and one cancelled plan.

    anyio.run(scenario)


@pytest.mark.parametrize("outcome", ["success", "known_model_error"])
def test_cancellation_waits_for_started_model_worker_settlement(gateway_scope, outcome):
    """Cancellation cannot detach an already-started, potentially billed worker."""
    started, release, completed = Event(), Event(), Event()
    failed_call_id = str(uuid4())
    response = (
        intent()
        if outcome == "success"
        else ModelError(
            "model_incomplete",
            "模型输出未完成",
            details={"model_call_id": failed_call_id, "execution_uncertain": True},
        )
    )

    class BlockingModel(ScriptedModel):
        def propose(self, *args, **kwargs):
            started.set()
            try:
                assert release.wait(5), "test model worker was not released"
                return super().propose(*args, **kwargs)
            finally:
                completed.set()

    class SettlementAwareJournal(MemoryJournal):
        def finish(self, identifier, scope, result):
            # Assert inside finalization: AnyIO runner teardown may otherwise wait
            # for an abandoned thread and hide an incorrectly early snapshot.
            assert completed.is_set()
            super().finish(identifier, scope, result)

    async def scenario():
        model = BlockingModel([response])
        harness = Harness(gateway_scope, journal=SettlementAwareJournal())
        harness.model = model
        harness.service.model_factory = lambda settings, engine: model
        observed_completion = []
        timer = Timer(0.1, release.set)
        timer.daemon = True

        async def run():
            try:
                await harness.service.run(
                    QueryInput(question="九月净销售额", reference_date=REFERENCE_DATE),
                    gateway_scope,
                )
            except anyio.get_cancelled_exc_class():
                observed_completion.append(completed.is_set())

        try:
            with anyio.fail_after(5):
                async with anyio.create_task_group() as group:
                    group.start_soon(run)
                    while not started.is_set():
                        await anyio.sleep(0.005)
                    assert not completed.is_set()
                    # This release runs independently of the cancelled AnyIO group.
                    timer.start()
                    group.cancel_scope.cancel()
        finally:
            release.set()
            timer.cancel()
        assert observed_completion == [True] and completed.is_set()
        assert len(model.calls) == 1 and harness.gateways == []
        assert len(harness.journal.finished) == 1
        result = harness.journal.finished[0]
        assert result["status"] == "cancelled" and result["answer"] is None
        assert result["evidence"]["workflow"]["termination"] == "external_cancellation"
        assert visited(result) == ["model_intent"]
        assert result["error"]["stage"] == "model_intent"
        assert result["error"]["execution_uncertain"] is (outcome == "known_model_error")
        assert result["evidence"]["tool_calls"] == []
        if outcome == "success":
            identifier = model.receipts[0]["model_call_id"]
            assert result["evidence"]["model_call_refs"] == [identifier]
            assert len(result["evidence"]["model_calls"]) == 1
            assert result["evidence"]["model_calls"][0]["model_call_id"] == identifier
        else:
            assert result["evidence"]["model_call_refs"] == [failed_call_id]
            assert result["evidence"]["model_calls"] == []

    anyio.run(scenario)

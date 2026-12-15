"""An explicit parent graph and a resource-owned query subgraph."""

from functools import lru_cache

from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime

from datapilot.analysis.state import ExecutionContext, GraphState
from datapilot.observability import current_recorder
from datapilot.semantic.errors import SemanticError

GRAPH_VERSION = "datapilot-query-graph-1.0.0"
PARENT_NODE_NAMES = (
    "model_intent",
    "normalize",
    "tools",
    "completed",
    "clarification",
    "unsupported",
    "failed",
)
CHILD_NODE_NAMES = (
    "semantic_plan",
    "model_sql",
    "query_sql",
    "query_metrics",
    "answer",
)


def _context(runtime: Runtime[ExecutionContext]) -> ExecutionContext:
    if not isinstance(runtime.context, ExecutionContext):
        raise TypeError("a trusted ExecutionContext is required for each graph invocation")
    return runtime.context


def _node(name):
    async def execute(state: GraphState, runtime: Runtime[ExecutionContext]):
        validated = GraphState.model_validate(state)
        async with current_recorder().aspan("node", name) as span:
            result = await _context(runtime).runtime.step(name, validated)
            checked = GraphState.model_validate(result)
            observe_node_result(span, name, checked)
            return checked.model_dump(mode="python")

    execute.__name__ = name
    return execute


def observe_node_result(span, name, state):
    """Describe the returned state without confusing a terminal marker with failure.

    Runtime steps catch business exceptions and return a failed state. Such a
    step failed even though Python did not raise. The later ``failed`` marker
    successfully validates that state and is itself a successful node.
    """
    if name != "failed" and state.status in {"failed", "cancelled", "suspended", "blocked"}:
        span.outcome(state.status, code=state.status)
    else:
        span.outcome("success")


def _after_intent(state):
    status = GraphState.model_validate(state).status
    return {
        "failed": "failed",
        "clarification_required": "clarification",
        "unsupported": "unsupported",
    }.get(status, "normalize")


def _after_normalize(state):
    return "failed" if GraphState.model_validate(state).status == "failed" else "tools"


def _after_tools(state):
    return {
        "completed": "completed",
        "clarification_required": "clarification",
        "unsupported": "unsupported",
    }.get(GraphState.model_validate(state).status, "failed")


def _after_plan(state):
    checked = GraphState.model_validate(state)
    if checked.status != "running":
        return END
    return "model_sql" if checked.mode == "sql" else "query_metrics"


def _continue_to(target):
    def choose(state):
        return target if GraphState.model_validate(state).status == "running" else END

    return choose


@lru_cache(maxsize=1)
def _child_workflow():
    graph = StateGraph(GraphState, context_schema=ExecutionContext)
    for name in CHILD_NODE_NAMES:
        graph.add_node(name, _node(name))
    graph.add_edge(START, "semantic_plan")
    graph.add_conditional_edges("semantic_plan", _after_plan, ["model_sql", "query_metrics", END])
    graph.add_conditional_edges("model_sql", _continue_to("query_sql"), ["query_sql", END])
    graph.add_conditional_edges("query_sql", _continue_to("query_metrics"), ["query_metrics", END])
    graph.add_conditional_edges("query_metrics", _continue_to("answer"), ["answer", END])
    graph.add_edge("answer", END)
    return graph.compile(checkpointer=None, name="datapilot_query_steps")


async def _tools(state: GraphState, runtime: Runtime[ExecutionContext]):
    async with current_recorder().aspan("node", "tools") as span:
        result = await _owned_tools(state, runtime)
        observe_node_result(span, "tools", GraphState.model_validate(result))
        return result


async def _owned_tools(state: GraphState, runtime: Runtime[ExecutionContext]):
    """One node owns gateway entry, child execution and gateway exit."""
    context = _context(runtime)
    state = GraphState.model_validate(state)
    state = GraphState.model_validate(await context.runtime.step("tools", state))
    if state.status != "running":
        return state.model_dump(mode="python")
    try:
        async with context.runtime.tools():
            output = await _child_workflow().ainvoke(
                state.model_dump(mode="python"),
                context=context,
                config={"callbacks": [], "recursion_limit": 12},
            )
            state = GraphState.model_validate(output)
        if not context.runtime.cleanup_ok:
            raise SemanticError("query_cleanup_failed", "工具连接清理失败，暂停交付结果")
        if state.status == "running":
            raise SemanticError("query_graph_incomplete", "执行图未生成可交付的终态")
    except Exception as exc:
        state = GraphState.model_validate(context.runtime.resource_failure(state, exc))
    return state.model_dump(mode="python")


@lru_cache(maxsize=1)
def get_workflow():
    """Share immutable compiled topology, with no shared run state or checkpoint."""
    graph = StateGraph(GraphState, context_schema=ExecutionContext)
    for name in PARENT_NODE_NAMES:
        graph.add_node(name, _tools if name == "tools" else _node(name))
    graph.add_edge(START, "model_intent")
    graph.add_conditional_edges(
        "model_intent", _after_intent, ["normalize", "failed", "clarification", "unsupported"]
    )
    graph.add_conditional_edges("normalize", _after_normalize, ["tools", "failed"])
    graph.add_conditional_edges(
        "tools", _after_tools, ["completed", "clarification", "unsupported", "failed"]
    )
    for name in ("completed", "clarification", "unsupported", "failed"):
        graph.add_edge(name, END)
    return graph.compile(checkpointer=None, name="datapilot_query_workflow")


def topology():
    """Describe the very compiled graphs used for execution, without run inputs."""
    return {
        "graph_version": GRAPH_VERSION,
        "parent_node_names": list(PARENT_NODE_NAMES),
        "child_node_names": list(CHILD_NODE_NAMES),
        "parent_mermaid": get_workflow().get_graph().draw_mermaid(),
        "child_mermaid": _child_workflow().get_graph().draw_mermaid(),
    }

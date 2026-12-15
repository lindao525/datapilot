"""Offline saver contract checks; SQLite replaces IO, never a live model or PG."""

import threading
from contextlib import contextmanager
from datetime import date
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from langgraph.checkpoint.base import empty_checkpoint
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel
from sqlalchemy import create_engine, event, select
from sqlalchemy.pool import StaticPool

from datapilot.persistence.schema_recovery import analysis_checkpoints, analysis_pending_writes
from datapilot.recovery.crypto import Vault
from datapilot.recovery.saver import FencedPostgresSaver, JsonCheckpointSerializer
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import PeriodSpec, QueryRequest


class OfflineStore:
    def __init__(self):
        self.engine = create_engine(
            "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )

        @event.listens_for(self.engine, "connect")
        def attach(conn, _record):
            conn.execute("ATTACH DATABASE ':memory:' AS platform")

        analysis_checkpoints.create(self.engine)
        analysis_pending_writes.create(self.engine)
        self.stale = False
        self.calls = []
        self.lock = threading.Lock()

    @contextmanager
    def tx(self, token):
        with self.lock, self.engine.begin() as conn:
            self.calls.append((token, threading.get_ident()))
            if self.stale:
                raise SemanticError("recovery_fenced", "旧租约已失效", status=409)
            yield conn


@pytest.fixture
def saver(tmp_path):
    store = OfflineStore()
    token = SimpleNamespace(
        query_id=uuid4(),
        principal_id="alice",
        org_id="org-a",
        scope_sha256="scope",
        attempt_id=uuid4(),
        fence=1,
        binding_sha256="binding",
        data_version=2,
    )
    value = FencedPostgresSaver(store, token, Vault.prepare(tmp_path))
    yield value
    store.engine.dispose()


def config(saver, namespace="", checkpoint_id=None):
    value = {"thread_id": str(saver.token.query_id), "checkpoint_ns": namespace}
    if checkpoint_id is not None:
        value["checkpoint_id"] = checkpoint_id
    return {"configurable": value}


def checkpoint(identifier):
    value = empty_checkpoint()
    value["id"] = identifier
    value["ts"] = "2026-10-25T00:00:00+00:00"
    value["channel_values"] = {"n": 5, "items": [{"a": None}], "empty": []}
    value["channel_versions"] = {"n": 7, "items": 2}
    value["versions_seen"] = {"node": {"n": 6}}
    return value


def test_complete_checkpoint_parent_metadata_and_encrypted_storage(saver):
    first = saver.put(config(saver), checkpoint("001"), {"step": -1, "source": "input"}, {"n": 7})
    second = saver.put(first, checkpoint("002"), {"step": 0, "source": "loop"}, {"n": 8})
    value = saver.get_tuple(config(saver))
    assert value.config == second
    assert value.checkpoint == checkpoint("002")
    assert value.metadata == {"step": 0, "source": "loop"}
    assert value.parent_config == first
    assert value.pending_writes == []
    assert saver.get(first) == checkpoint("001")
    with saver.store.engine.connect() as conn:
        row = conn.execute(select(analysis_checkpoints)).mappings().first()
    assert '"channel_values"' not in row["checkpoint_bundle"]
    bundle = saver.vault.open(
        row["checkpoint_bundle"], binding=saver._binding("", "001", "checkpoint")
    )
    assert bundle["new_versions"] == {"n": 7}


def test_pending_writes_idempotency_special_overwrite_and_task_path_order(saver):
    saved = saver.put(config(saver), checkpoint("001"), {"step": 0}, {})
    saver.put_writes(
        saved, [("n", 1), ("__error__", RuntimeError("API_KEY=secret"))], "task-z", "a"
    )
    saver.put_writes(saved, [("n", 999), ("__error__", ValueError("other_secret"))], "task-z", "a")
    saver.put_writes(saved, [("n", 2)], "task-a", "z")
    value = saver.get_tuple(saved)
    assert value.pending_writes == [
        ("task-z", "__error__", "datapilot_graph_node_failed"),
        ("task-z", "n", 1),
        ("task-a", "n", 2),
    ]
    with saver.store.engine.connect() as conn:
        encrypted = "".join(conn.execute(select(analysis_pending_writes.c.writes_bundle)).scalars())
    assert "secret" not in encrypted


def test_pending_writes_survive_before_snapshot_and_are_invisible_until_snapshot(saver):
    pending_config = config(saver, "nested", "001")
    saver.put_writes(pending_config, [("n", 7)], "task-a", "node/first")
    saver.put_writes(pending_config, [("n", 99)], "task-a", "node/first")
    replacement = FencedPostgresSaver(saver.store, saver.token, saver.vault)
    assert replacement.get_tuple(pending_config) is None
    assert replacement.get_tuple(config(saver, "nested")) is None
    assert list(replacement.list(None)) == []
    with saver.store.engine.connect() as conn:
        assert len(conn.execute(select(analysis_pending_writes)).all()) == 1
    saved = replacement.put(config(saver, "nested"), checkpoint("001"), {"step": 0}, {})
    assert replacement.get_tuple(saved).pending_writes == [("task-a", "n", 7)]
    assert replacement.get_tuple(config(saver)) is None


def test_pending_writes_reject_cross_job_config_before_storage(saver):
    calls_before = len(saver.store.calls)
    with pytest.raises(SemanticError):
        saver.put_writes(
            {"configurable": {"thread_id": str(uuid4()), "checkpoint_id": "001"}},
            [("n", 7)],
            "task-a",
        )
    assert len(saver.store.calls) == calls_before


def test_listing_is_scoped_filterable_and_descending(saver):
    for identifier in ("001", "002", "003"):
        saver.put(config(saver), checkpoint(identifier), {"step": int(identifier) % 2}, {})
    saver.put(config(saver, "subgraph"), checkpoint("004"), {"step": 1}, {})
    assert [item.checkpoint["id"] for item in saver.list(config(saver))] == ["003", "002", "001"]
    assert [item.checkpoint["id"] for item in saver.list(None, filter={"step": 1}, limit=2)] == [
        "004",
        "003",
    ]
    assert [
        item.checkpoint["id"]
        for item in saver.list(
            config(saver),
            before=config(saver, checkpoint_id="003"),
            limit=1,
        )
    ] == ["002"]
    assert list(saver.list(None, limit=0)) == []


def test_stale_fence_blocks_all_io_and_checkpoint_is_append_only(saver):
    saved = saver.put(config(saver), checkpoint("001"), {}, {})
    assert saver.put(config(saver), checkpoint("001"), {}, {}) == saved
    with pytest.raises(SemanticError, match="不同内容"):
        saver.put(config(saver), checkpoint("001"), {"step": 4}, {})
    saver.store.stale = True
    for action in (
        lambda: saver.put(saved, checkpoint("002"), {}, {}),
        lambda: saver.put_writes(saved, [("n", 2)], "task"),
        lambda: saver.get_tuple(saved),
        lambda: list(saver.list(None)),
    ):
        with pytest.raises(SemanticError, match="旧租约"):
            action()


def test_repeated_checkpoint_ack_is_idempotent_without_rewriting_ciphertext(saver):
    original = checkpoint("001")
    saved = saver.put(config(saver), original, {"a": 1, "b": "value"}, {"n": 7})
    with saver.store.engine.connect() as conn:
        before = dict(conn.execute(select(analysis_checkpoints)).mappings().one())
    assert saver.put(config(saver), original, {"b": "value", "a": 1}, {"n": 7}) == saved
    with saver.store.engine.connect() as conn:
        after = dict(conn.execute(select(analysis_checkpoints)).mappings().one())
    assert before == after
    for metadata, versions in (
        ({"a": True, "b": "value"}, {"n": 7}),
        ({"a": 1, "b": "value"}, {"n": 8}),
    ):
        with pytest.raises(SemanticError, match="不同内容"):
            saver.put(config(saver), original, metadata, versions)


def test_unknown_model_and_subclass_are_rejected_before_serializer_runs():
    serializer = JsonCheckpointSerializer()
    calls = []

    class Unexpected(BaseModel):
        value: str

        def model_dump(self, *args, **kwargs):
            calls.append("unexpected")
            return {"value": "secret"}

    class PeriodSubclass(PeriodSpec):
        def model_dump(self, *args, **kwargs):
            calls.append("subclass")
            return {"value": "secret"}

    for value in (
        Unexpected(value="secret"),
        PeriodSubclass(kind="date_range", start=date(2026, 10, 1), end=date(2026, 10, 2)),
    ):
        with pytest.raises(SemanticError):
            serializer.dumps_typed(value)
    assert calls == []


def test_wrong_thread_and_bound_ciphertext_substitution_fail(saver):
    with pytest.raises(SemanticError):
        saver.get_tuple({"configurable": {"thread_id": str(uuid4())}})
    first = saver.put(config(saver), checkpoint("001"), {}, {})
    saver.put(first, checkpoint("002"), {}, {})
    with saver.store.engine.begin() as conn:
        ciphertext = conn.execute(
            select(analysis_checkpoints.c.checkpoint_bundle).where(
                analysis_checkpoints.c.checkpoint_id == "001"
            )
        ).scalar_one()
        conn.execute(
            analysis_checkpoints.update()
            .where(analysis_checkpoints.c.checkpoint_id == "002")
            .values(checkpoint_bundle=ciphertext)
        )
    with pytest.raises(SemanticError, match="绑定"):
        saver.get_tuple(config(saver))


def test_json_serializer_has_explicit_types_and_never_constructs_objects():
    serializer = JsonCheckpointSerializer()

    class Payload(BaseModel):
        day: date
        pair: tuple[int, str]

    value = QueryRequest(
        catalog_version="v1",
        metrics=("net",),
        period=PeriodSpec(kind="calendar_month", start=date(2026, 10, 1), end=date(2026, 11, 1)),
    )
    restored = serializer.loads_typed(serializer.dumps_typed({"payload": value}))
    assert restored["payload"]["metrics"] == ["net"]
    assert restored["payload"]["period"]["start"] == "2026-10-01"
    for value in (
        object(),
        b"bytes",
        {1: "key"},
        float("nan"),
        RuntimeError("secret"),
        Payload(day=date(2026, 10, 25), pair=(2, "a")),
    ):
        with pytest.raises(SemanticError):
            serializer.dumps_typed(value)
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(SemanticError):
        serializer.dumps_typed(cyclic)
    for typed in (("pickle", b"payload"), ("json", b'{"a":1,"a":2}'), ("json", b"NaN")):
        with pytest.raises(SemanticError):
            serializer.loads_typed(typed)


def test_parent_link_is_authenticated_and_config_validation_is_strict(saver):
    saved = saver.put(config(saver), checkpoint("001"), {}, {})
    for candidate in (
        {},
        {"configurable": {"thread_id": saver.token.query_id}},
        config(saver, "x" * 201),
        config(saver, "bad\x00namespace"),
        config(saver, checkpoint_id="x" * 101),
    ):
        with pytest.raises(SemanticError):
            saver.get_tuple(candidate)
    for limit in (-1, True):
        with pytest.raises(SemanticError):
            list(saver.list(saved, limit=limit))
    with saver.store.engine.begin() as conn:
        conn.execute(analysis_checkpoints.update().values(parent_checkpoint_id="forged"))
    with pytest.raises(SemanticError):
        saver.get_tuple(saved)


def test_error_pending_write_resumes_failed_real_graph_with_new_saver(saver):
    class State(BaseModel):
        n: int

    def compile_graph(checkpointer, fail):
        def work(state):
            if fail:
                raise RuntimeError("secret_exception_message")
            return {"n": state.n + 1}

        builder = StateGraph(State)
        builder.add_node("work", work)
        builder.add_edge(START, "work")
        builder.add_edge("work", END)
        return builder.compile(checkpointer=checkpointer)

    async def exercise():
        with pytest.raises(RuntimeError, match="secret_exception_message"):
            await compile_graph(saver, True).ainvoke({"n": 4}, config(saver))
        saved = await saver.aget_tuple(config(saver))
        errors = [value for _, channel, value in saved.pending_writes if channel == "__error__"]
        assert errors == ["datapilot_graph_node_failed"]
        replacement = FencedPostgresSaver(saver.store, saver.token, saver.vault)
        assert await compile_graph(replacement, False).ainvoke(None, config(saver)) == {"n": 5}

    anyio.run(exercise)


def test_async_real_langgraph_static_interrupt_resume_new_saver(saver):
    class State(BaseModel):
        n: int

    def compile_graph(checkpointer):
        graph = StateGraph(State)
        graph.add_node("first", lambda state: {"n": state.n + 1})
        graph.add_node("second", lambda state: {"n": state.n * 2})
        graph.add_edge(START, "first")
        graph.add_edge("first", "second")
        graph.add_edge("second", END)
        return graph.compile(checkpointer=checkpointer, interrupt_after=["first"])

    async def exercise():
        event_loop_thread = threading.get_ident()
        original = compile_graph(saver)
        assert await original.ainvoke({"n": 4}, config(saver)) == {"n": 5}
        state = await original.aget_state(config(saver))
        assert state.next == ("second",)
        replacement = FencedPostgresSaver(saver.store, saver.token, saver.vault)
        restored = compile_graph(replacement)
        assert await restored.ainvoke(None, config(saver)) == {"n": 10}
        assert (await restored.aget_state(config(saver))).next == ()
        history = [value async for value in replacement.alist(config(saver))]
        assert len(history) >= 4
        assert all(thread != event_loop_thread for _, thread in saver.store.calls)

    anyio.run(exercise)

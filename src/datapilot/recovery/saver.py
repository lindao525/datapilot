"""LangGraph checkpoint persistence inside the job store's fenced transactions.

Only a narrow JSON value language is persisted. No import names, constructors,
pickle or arbitrary object deserialization are part of the recovery protocol.
"""

import json
import math
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, date, datetime
from typing import Any

import anyio
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    writes_sort_key,
)
from pydantic import BaseModel
from sqlalchemy import insert, select, update

from datapilot.analysis.plans import PlanState, TaskStep
from datapilot.analysis.state import GraphState
from datapilot.persistence.schema_recovery import (
    analysis_checkpoints as checkpoints,
)
from datapilot.persistence.schema_recovery import (
    analysis_pending_writes as pending,
)
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import ComparisonSpec, DimensionFilter, PeriodSpec, QueryRequest

MAX_JSON_BYTES = 1024 * 1024
_MODEL_TYPES = frozenset(
    {
        PlanState,
        TaskStep,
        QueryRequest,
        PeriodSpec,
        ComparisonSpec,
        DimensionFilter,
        GraphState,
    }
)


def _invalid():
    return SemanticError("recovery_invalid_checkpoint", "检查点格式或配置无效", status=422)


def _plain(value: Any, active=None, depth=0):
    """Normalize explicitly supported Python values; reject cycles/unknown objects."""
    if depth > 100:
        raise _invalid()
    if active is None:
        active = set()
    kind = type(value)
    if value is None or kind in (str, bool, int):
        return value
    if kind is float:
        if not math.isfinite(value):
            raise _invalid()
        return value
    if kind in (date, datetime):
        return value.isoformat()
    if isinstance(value, BaseModel):
        if kind not in _MODEL_TYPES or id(value) in active:
            raise _invalid()
        active.add(id(value))
        try:
            # Inspect nested model values before Pydantic can erase their type
            # identity during JSON conversion (including Any-valued results).
            _plain(value.__dict__, active, depth + 1)
            encoded = value.model_dump(mode="json")
        except SemanticError:
            raise
        except Exception:
            raise _invalid() from None
        finally:
            active.remove(id(value))
        return _plain(encoded, active, depth + 1)
    if kind not in (dict, list, tuple) or id(value) in active:
        raise _invalid()
    active.add(id(value))
    try:
        if kind is dict:
            if any(type(key) is not str for key in value):
                raise _invalid()
            return {key: _plain(child, active, depth + 1) for key, child in value.items()}
        return [_plain(child, active, depth + 1) for child in value]
    finally:
        active.remove(id(value))


class JsonCheckpointSerializer:
    """Safe BaseCheckpointSaver serializer; all loads return JSON builtins only."""

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        try:
            raw = json.dumps(
                _plain(obj),
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            if len(raw) > MAX_JSON_BYTES:
                raise _invalid()
            return "json", raw
        except SemanticError:
            raise
        except Exception:
            raise _invalid() from None

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise _invalid()
                result[key] = value
            return result

        def constant(_value):
            raise _invalid()

        try:
            kind, raw = data
            if kind != "json" or type(raw) is not bytes or len(raw) > MAX_JSON_BYTES:
                raise _invalid()
            value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
            return _plain(value)
        except SemanticError:
            raise
        except Exception:
            raise _invalid() from None


class FencedPostgresSaver(BaseCheckpointSaver[int]):
    """Complete checkpoint/parent/pending-write contract for one leased job.

    ``store.tx(token)`` validates app role, owner, attempt, fence, live lease and
    data epoch on the very connection used below. Async entry points move the
    synchronous transaction to AnyIO's worker thread, preserving Windows'
    Proactor event loop for MCP subprocess transport.
    """

    def __init__(self, store, token, vault):
        super().__init__(serde=JsonCheckpointSerializer())
        self.store = store
        self.token = token
        self.vault = vault

    @staticmethod
    def _string(value, maximum, *, empty=False):
        if (
            type(value) is not str
            or len(value) > maximum
            or (not empty and not value)
            or "\x00" in value
        ):
            raise _invalid()
        return value

    def _config(self, config, *, checkpoint_required=False):
        if not isinstance(config, dict) or not isinstance(config.get("configurable"), dict):
            raise _invalid()
        configurable = config["configurable"]
        if configurable.get("thread_id") != str(self.token.query_id):
            raise _invalid()
        namespace = self._string(configurable.get("checkpoint_ns", ""), 200, empty=True)
        checkpoint_id = configurable.get("checkpoint_id")
        if checkpoint_id is not None:
            checkpoint_id = self._string(checkpoint_id, 100)
        if checkpoint_required and checkpoint_id is None:
            raise _invalid()
        return namespace, checkpoint_id

    def _result_config(self, namespace, checkpoint_id):
        return {
            "configurable": {
                "thread_id": str(self.token.query_id),
                "checkpoint_ns": namespace,
                "checkpoint_id": checkpoint_id,
            }
        }

    def _binding(self, namespace, checkpoint_id, payload_type, **extra):
        return {
            "query_id": str(self.token.query_id),
            "principal_id": self.token.principal_id,
            "org_id": self.token.org_id,
            "scope_sha256": self.token.scope_sha256,
            "binding_sha256": self.token.binding_sha256,
            "data_version": self.token.data_version,
            "checkpoint_ns": namespace,
            "checkpoint_id": checkpoint_id,
            "type": payload_type,
            **extra,
        }

    def _where(self, table, namespace, checkpoint_id=None):
        clauses = [table.c.query_id == self.token.query_id, table.c.checkpoint_ns == namespace]
        if checkpoint_id is not None:
            clauses.append(table.c.checkpoint_id == checkpoint_id)
        return clauses

    def _tuple(self, conn, row):
        namespace, checkpoint_id = row["checkpoint_ns"], row["checkpoint_id"]
        bundle = self.vault.open(
            row["checkpoint_bundle"], binding=self._binding(namespace, checkpoint_id, "checkpoint")
        )
        if (
            type(bundle) is not dict
            or set(bundle) != {"checkpoint", "metadata", "new_versions", "parent_checkpoint_id"}
            or type(bundle["checkpoint"]) is not dict
            or bundle["checkpoint"].get("id") != checkpoint_id
            or type(bundle["metadata"]) is not dict
            or type(bundle["new_versions"]) is not dict
            or bundle["parent_checkpoint_id"] != row["parent_checkpoint_id"]
        ):
            raise _invalid()
        ordered = []
        for item in conn.execute(
            select(pending).where(*self._where(pending, namespace, checkpoint_id))
        ).mappings():
            value = self.vault.open(
                item["writes_bundle"],
                binding=self._binding(
                    namespace,
                    checkpoint_id,
                    "pending_write",
                    task_id=item["task_id"],
                    write_index=item["write_index"],
                ),
            )
            if type(value) is not dict or set(value) != {"channel", "value", "task_path"}:
                raise _invalid()
            channel = self._string(value["channel"], 200)
            task_path = self._string(value["task_path"], 2000, empty=True)
            ordered.append(
                (
                    writes_sort_key(task_path, item["task_id"], item["write_index"]),
                    (item["task_id"], channel, value["value"]),
                )
            )
        ordered.sort(key=lambda item: item[0])
        return CheckpointTuple(
            config=self._result_config(namespace, checkpoint_id),
            checkpoint=bundle["checkpoint"],
            metadata=bundle["metadata"],
            parent_config=(
                self._result_config(namespace, row["parent_checkpoint_id"])
                if row["parent_checkpoint_id"] is not None
                else None
            ),
            pending_writes=[value for _, value in ordered],
        )

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        namespace, checkpoint_id = self._config(config)
        statement = (
            select(checkpoints)
            .where(*self._where(checkpoints, namespace, checkpoint_id))
            .order_by(checkpoints.c.checkpoint_id.desc())
            .limit(1)
        )
        with self.store.tx(self.token) as conn:
            row = conn.execute(statement).mappings().first()
            return self._tuple(conn, row) if row is not None else None

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        namespace, parent_id = self._config(config)
        if type(checkpoint) is not dict or type(metadata) is not dict:
            raise _invalid()
        checkpoint_id = self._string(checkpoint.get("id"), 100)
        bundle = _plain(
            {
                "checkpoint": checkpoint,
                "metadata": metadata,
                "new_versions": new_versions,
                "parent_checkpoint_id": parent_id,
            }
        )
        if type(bundle["new_versions"]) is not dict:
            raise _invalid()
        encrypted = self.vault.seal(
            bundle, binding=self._binding(namespace, checkpoint_id, "checkpoint")
        )
        with self.store.tx(self.token) as conn:
            existing = (
                conn.execute(
                    select(checkpoints).where(*self._where(checkpoints, namespace, checkpoint_id))
                )
                .mappings()
                .first()
            )
            if existing is not None:
                persisted = self.vault.open(
                    existing["checkpoint_bundle"],
                    binding=self._binding(namespace, checkpoint_id, "checkpoint"),
                )
                if existing["parent_checkpoint_id"] != parent_id or self.serde.dumps_typed(
                    persisted
                ) != self.serde.dumps_typed(bundle):
                    raise SemanticError(
                        "recovery_checkpoint_conflict", "检查点标识已绑定不同内容", status=409
                    )
                return self._result_config(namespace, checkpoint_id)
            conn.execute(
                insert(checkpoints).values(
                    query_id=self.token.query_id,
                    checkpoint_ns=namespace,
                    checkpoint_id=checkpoint_id,
                    parent_checkpoint_id=parent_id,
                    checkpoint_bundle=encrypted,
                    created_at=datetime.now(UTC),
                )
            )
        return self._result_config(namespace, checkpoint_id)

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        namespace, checkpoint_id = self._config(config, checkpoint_required=True)
        self._string(task_id, 100)
        self._string(task_path, 2000, empty=True)
        rows = []
        for index, (channel, value) in enumerate(writes):
            self._string(channel, 200)
            # LangGraph stores an Exception on task failure. Never persist its
            # potentially sensitive message, repr, traceback or constructor.
            if channel == "__error__" and isinstance(value, BaseException):
                value = "datapilot_graph_node_failed"
            write_index = WRITES_IDX_MAP.get(channel, index)
            encrypted = self.vault.seal(
                _plain({"channel": channel, "value": value, "task_path": task_path}),
                binding=self._binding(
                    namespace,
                    checkpoint_id,
                    "pending_write",
                    task_id=task_id,
                    write_index=write_index,
                ),
            )
            rows.append((write_index, encrypted))
        # LangGraph schedules snapshot saves and pending writes independently:
        # these writes may commit before put() for this checkpoint id. Migration
        # 0009 therefore binds rows to the job, not to snapshot arrival order.
        # get_tuple/list only expose writes through an authenticated checkpoint.
        # The job row lock held by tx serializes these updates across workers.
        with self.store.tx(self.token) as conn:
            for write_index, encrypted in rows:
                conditions = [
                    *self._where(pending, namespace, checkpoint_id),
                    pending.c.task_id == task_id,
                    pending.c.write_index == write_index,
                ]
                exists = conn.execute(select(pending.c.write_index).where(*conditions)).first()
                if exists is None:
                    conn.execute(
                        insert(pending).values(
                            query_id=self.token.query_id,
                            checkpoint_ns=namespace,
                            checkpoint_id=checkpoint_id,
                            task_id=task_id,
                            write_index=write_index,
                            writes_bundle=encrypted,
                        )
                    )
                elif write_index < 0:
                    conn.execute(update(pending).where(*conditions).values(writes_bundle=encrypted))

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        if limit is not None and (type(limit) is not int or limit < 0):
            raise _invalid()
        if filter is not None and type(filter) is not dict:
            raise _invalid()
        criteria = [checkpoints.c.query_id == self.token.query_id]
        if config is not None:
            namespace, checkpoint_id = self._config(config)
            criteria.extend(self._where(checkpoints, namespace, checkpoint_id))
        if before is not None:
            _, before_id = self._config(before, checkpoint_required=True)
            criteria.append(checkpoints.c.checkpoint_id < before_id)
        statement = (
            select(checkpoints).where(*criteria).order_by(checkpoints.c.checkpoint_id.desc())
        )
        if filter is None and limit is not None:
            statement = statement.limit(limit)
        results = []
        with self.store.tx(self.token) as conn:
            for row in conn.execute(statement).mappings():
                item = self._tuple(conn, row)
                if filter is not None and any(item.metadata.get(k) != v for k, v in filter.items()):
                    continue
                if limit is not None and len(results) >= limit:
                    break
                results.append(item)
        yield from results

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        return await anyio.to_thread.run_sync(self.get_tuple, config)

    async def aput(self, config, checkpoint, metadata, new_versions):
        return await anyio.to_thread.run_sync(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(self, config, writes, task_id, task_path=""):
        await anyio.to_thread.run_sync(self.put_writes, config, writes, task_id, task_path)

    async def alist(
        self,
        config,
        *,
        filter=None,
        before=None,
        limit=None,
    ) -> AsyncIterator[CheckpointTuple]:
        def collect():
            return list(self.list(config, filter=filter, before=before, limit=limit))

        values = await anyio.to_thread.run_sync(collect)
        for value in values:
            yield value

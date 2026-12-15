"""Bounded independent transactions; telemetry never shares the business pool."""

import threading
from weakref import WeakKeyDictionary

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from datapilot.deployment.network import mode, validate_compose_database
from datapilot.observability.models import MAX_SPANS
from datapilot.persistence.schema_observability import execution_spans
from datapilot.persistence.schema_queries import query_runs

_pools = WeakKeyDictionary()
_lock = threading.Lock()


class SpanStore:
    def __init__(self, engine):
        self.engine = engine

    def begin(self, values):
        with self.engine.begin() as connection:
            owner = connection.execute(
                sa.select(query_runs.c.query_id)
                .where(
                    query_runs.c.query_id == values["query_id"],
                    query_runs.c.principal_id == values["principal_id"],
                    query_runs.c.org_id == values["org_id"],
                    query_runs.c.scope_sha256 == values["scope_sha256"],
                )
                .with_for_update()
            ).first()
            if owner is None:
                return False
            count = connection.scalar(
                sa.select(sa.func.count())
                .select_from(execution_spans)
                .where(execution_spans.c.query_id == values["query_id"])
            )
            if count >= MAX_SPANS:
                return False
            connection.execute(sa.insert(execution_spans).values(**values))
            return True

    def finish(self, span_id, values):
        with self.engine.begin() as connection:
            return (
                connection.execute(
                    sa.update(execution_spans)
                    .where(
                        execution_spans.c.span_id == span_id,
                        execution_spans.c.status == "open",
                    )
                    .values(**values)
                ).rowcount
                == 1
            )


def store_for(engine):
    """Only real app-role PostgreSQL engines can create a local observation sink."""
    if (
        not isinstance(engine, Engine)
        or engine.dialect.name != "postgresql"
        or engine.url.username != "datapilot_app"
    ):
        return None
    with _lock:
        existing = _pools.get(engine)
        if existing is not None:
            return SpanStore(existing)
        local = engine.url.host in {"127.0.0.1", "localhost", "::1"}
        if mode() == "compose":
            # Match the business pool's exception for this exact private service.
            # A non-loopback name alone never authorizes disabling TLS.
            validate_compose_database(engine.url)
            local = True
        sink = sa.create_engine(
            engine.url,
            pool_size=1,
            max_overflow=0,
            pool_timeout=0.1,
            pool_pre_ping=False,
            hide_parameters=True,
            echo=False,
            connect_args={
                "connect_timeout": 1,
                "options": "-c timezone=UTC -c statement_timeout=250 -c lock_timeout=100",
                "sslmode": "disable" if local else "verify-full",
                "gssencmode": "disable",
            },
        )
        _pools[engine] = sink
        return SpanStore(sink)


def close_recorders(engine):
    if not isinstance(engine, Engine):
        return
    with _lock:
        sink = _pools.pop(engine, None)
    if sink is not None:
        sink.dispose()

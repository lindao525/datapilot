"""Offline TLS selection for the independent telemetry pool; no DB connection."""

from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import URL

from datapilot.observability import store


def app_url(**changes):
    values = {
        "drivername": "postgresql+psycopg",
        "username": "datapilot_app",
        "password": "offline-fixture",
        "host": "postgres",
        "port": 5432,
        "database": "datapilot",
    }
    return URL.create(**(values | changes))


def capture_sink(monkeypatch, url, deployment_mode):
    # Creating a SQLAlchemy Engine is lazy; neither engine is ever connected.
    parent = sa.create_engine(url)
    calls = []
    sink = SimpleNamespace(dispose=lambda: None)
    monkeypatch.setenv("DATAPILOT_DEPLOYMENT_MODE", deployment_mode)
    monkeypatch.setattr(store.sa, "create_engine", lambda *a, **kw: calls.append((a, kw)) or sink)
    return parent, calls, sink


def test_compose_telemetry_uses_validated_private_tls_exception_and_small_pool(monkeypatch):
    parent, calls, sink = capture_sink(monkeypatch, app_url(), "compose")
    try:
        assert store.store_for(parent).engine is sink
        assert store.store_for(parent).engine is sink  # one independent sink per runtime engine
        assert len(calls) == 1
        args, options = calls[0]
        assert args == (parent.url,)
        assert options["pool_size"] == 1 and options["max_overflow"] == 0
        assert options["pool_timeout"] == 0.1
        assert options["connect_args"] == {
            "connect_timeout": 1,
            "options": "-c timezone=UTC -c statement_timeout=250 -c lock_timeout=100",
            "sslmode": "disable",
            "gssencmode": "disable",
        }
    finally:
        store.close_recorders(parent)
        parent.dispose()


@pytest.mark.parametrize(
    "changes",
    [
        {"host": "arbitrary.internal"},
        {"host": "127.0.0.1"},
        {"port": 55433},
        {"database": "postgres"},
        {"query": {"sslmode": "disable"}},
    ],
)
def test_compose_telemetry_rejects_unapproved_target_before_sink_creation(monkeypatch, changes):
    parent, calls, _ = capture_sink(monkeypatch, app_url(**changes), "compose")
    try:
        with pytest.raises(ValueError, match="fixed least-privilege service target"):
            store.store_for(parent)
        assert calls == []
    finally:
        store.close_recorders(parent)
        parent.dispose()


@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", "disable"),
        ("postgres", "verify-full"),
        ("db.company.example", "verify-full"),
    ],
)
def test_host_telemetry_keeps_loopback_exception_and_remote_certificate_verification(
    monkeypatch,
    host,
    expected,
):
    parent, calls, _ = capture_sink(monkeypatch, app_url(host=host), "host")
    try:
        store.store_for(parent)
        assert calls[0][1]["connect_args"]["sslmode"] == expected
    finally:
        store.close_recorders(parent)
        parent.dispose()

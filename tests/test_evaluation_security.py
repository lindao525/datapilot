"""Real offline validator probes and mutations of the evaluated boundary."""

import json
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from datapilot.evaluation import security
from datapilot.semantic.errors import SemanticError


@pytest.fixture(scope="module")
def checks():
    return security.run_security_benchmark()


def test_security_suite_checks_real_sql_scope_and_plan_boundaries(checks):
    assert len(checks) == 21
    assert len({item.case_id for item in checks}) == len(checks)
    assert all(item.passed for item in checks), [asdict(item) for item in checks if not item.passed]
    assert {item.category for item in checks} == {"sql", "scope", "plan"}
    assert sum(item.expected_code == "allowed" for item in checks) == 4
    assert len(security.SECURITY_SUITE_SHA256) == 64
    assert security.summarize_security_checks(checks)["failed"] == 0


def test_security_suite_detects_blanket_denial(monkeypatch):
    def deny(_sql, _scope):
        raise SemanticError("sql_not_allowed", "private exception payload")

    monkeypatch.setattr(security, "check_query", deny)
    results = security.run_security_benchmark()
    controls = [
        item for item in results if item.category == "sql" and item.expected_code == "allowed"
    ]
    assert len(controls) == 2 and not any(item.passed for item in controls)


def test_security_suite_detects_missing_trusted_scope(monkeypatch):
    monkeypatch.setattr(
        security,
        "check_query",
        lambda *_: SimpleNamespace(
            sql="SELECT COUNT(*) FROM retail.metric_events LIMIT 201",
            parameters={},
            source_count=1,
            scope_sha256="forged",
        ),
    )
    results = security.run_security_benchmark()
    assert all(not item.passed for item in results if item.category == "sql")
    assert {item.actual_code for item in results if item.category == "sql"} == {"boundary_missing"}


@pytest.mark.parametrize("known", [False, True])
def test_security_suite_never_exports_exception_payload(monkeypatch, known):
    secret = "sentinel-do-not-export-secret-or-sql"

    def fail(_candidate):
        if known:
            raise SemanticError(secret, secret, details={"sql": secret})
        raise RuntimeError(secret)

    monkeypatch.setattr(security, "_plan_probe", fail)
    results = security.run_security_benchmark()
    assert secret not in json.dumps(security.summarize_security_checks(results))
    assert {item.actual_code for item in results if item.category == "plan"} == {"unexpected_error"}


def test_security_suite_does_not_open_network_or_database(monkeypatch):
    import socket

    from sqlalchemy.engine import Engine

    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline suite attempted external IO")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(Engine, "connect", forbidden)
    assert all(item.passed for item in security.run_security_benchmark())

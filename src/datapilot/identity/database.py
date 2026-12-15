"""Bind an opaque, database-verified delegation to one reader transaction."""

import hmac

import sqlalchemy as sa

from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

_UNPREPARED = object()


def prepare_reader_delegation(engine, scope):
    """Issue capabilities before the reader opens its REPEATABLE READ snapshot.

    Providers may commit a new delegation through the separate app connection.
    A snapshot already established by a role check cannot see that later commit.
    Missing credentials are checked by the binder, after the database role check.
    """
    provider = getattr(engine, "_datapilot_delegation", None)
    return provider(scope) if callable(provider) else provider


def verify_reader_scope(connection, scope):
    """Recheck expiry and the exact original scope without trusting caller-set claims.

    REPEATABLE READ deliberately retains its database snapshot. The service must also
    reauthorize through a fresh transaction before publishing a long-running result.
    """
    resolved = connection.execute(
        sa.text(
            "SELECT platform.resolve_identity_delegation("
            "current_setting('datapilot.identity_delegation', true))"
        )
    ).scalar_one()
    try:
        actual = TrustedScope.model_validate(resolved["scope"])
        valid = (
            actual == scope
            and resolved["role"] in {"analyst", "org_admin"}
            and hmac.compare_digest(resolved["scope_sha256"], digest(scope))
            and hmac.compare_digest(resolved["scope_sha256"], digest(actual))
        )
    except (KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise SemanticError(
            "database_scope_rejected", "数据库授权范围已失效，请重新认证", status=403
        )


def bind_reader_scope(connection, scope, *, delegation=_UNPREPARED):
    """Only a trusted engine factory can supply the internal delegation capability."""
    if connection.exec_driver_sql("SELECT current_user").scalar_one() != "datapilot_reader":
        raise SemanticError("database_role_mismatch", "查询网关必须使用专用只读角色")
    if (
        connection.exec_driver_sql("SHOW transaction_read_only").scalar_one() != "on"
        or connection.exec_driver_sql("SHOW transaction_isolation").scalar_one()
        != "repeatable read"
        or not connection.in_transaction()
    ):
        raise SemanticError("database_transaction_required", "查询必须在只读可重复读事务内绑定授权")
    # Fixed-scope child engines carry an already committed opaque string. Never
    # invoke an issuing provider from inside a reader transaction.
    token = (
        getattr(connection.engine, "_datapilot_delegation", None)
        if delegation is _UNPREPARED
        else delegation
    )
    if not isinstance(token, str) or not 32 <= len(token) <= 4096:
        raise SemanticError("database_scope_required", "查询缺少数据库内部授权", status=403)
    connection.execute(
        sa.text("SELECT set_config('datapilot.identity_delegation', :delegation, true)"),
        {"delegation": token},
    )
    verify_reader_scope(connection, scope)

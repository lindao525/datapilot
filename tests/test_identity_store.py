"""New identity unit checks and isolated PostgreSQL scenarios (run by the root agent)."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError, OperationalError

from datapilot.config import Settings
from datapilot.identity.models import AuthContext, IdentityError, SessionDTO
from datapilot.identity.passwords import token_hash
from datapilot.identity.store import MAX_LOGIN_FAILURES, IdentityStore, _permission, _username
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.migrate import migrate
from datapilot.persistence.schema_identity import delegations, login_attempts, sessions
from datapilot.semantic.catalog import digest


@pytest.fixture(scope="module")
def postgres(request):
    """Upgrade the existing isolated DB; never drop schemas or regenerate datasets."""
    settings = Settings(_env_file=Path(__file__).resolve().parents[1] / ".env")
    engines = {
        role: engine_for(local_url(settings, role, "datapilot_test"))
        for role in ("owner", "app", "reader")
    }
    try:
        with engines["owner"].connect() as connection:
            assert connection.scalar(sa.text("SELECT current_database()")) == "datapilot_test"
    except Exception:
        for engine in engines.values():
            engine.dispose()
        if request.config.getoption("--require-postgres"):
            pytest.fail("Required isolated PostgreSQL identity test target unavailable")
        pytest.skip("Prepare the existing isolated PostgreSQL database before identity acceptance")
    try:
        migrate(settings, "datapilot_test")
        with engines["owner"].connect() as connection:
            assert connection.scalar(sa.text("SELECT count(*) FROM retail.organizations")) > 0
        yield {"settings": settings, "engines": engines}
    finally:
        for engine in engines.values():
            engine.dispose()


@pytest.mark.parametrize(
    "value,expected",
    [("Alice", "alice"), (" Bob-19 ", "bob-19"), ("example.user@local", "example.user@local")],
)
def test_username_normalizes_once_without_case_sensitive_aliases(value, expected):
    assert _username(value) == expected


@pytest.mark.parametrize("value", [None, "", "x" * 65, "has spaces", "用户名", "../escape"])
def test_invalid_usernames_have_safe_errors(value):
    with pytest.raises(ValueError, match="invalid username"):
        _username(value)


@pytest.mark.parametrize(
    "role,action,allowed",
    [
        ("viewer", "read", True),
        ("viewer", "export", True),
        ("viewer", "analyze", False),
        ("analyst", "analyze", True),
        ("analyst", "manage", False),
        ("org_admin", "manage", True),
        ("invented", "read", False),
        ("org_admin", "invented", False),
    ],
)
def test_role_operation_matrix_is_independent_of_data_scope(role, action, allowed):
    if allowed:
        _permission(role, action)
    else:
        with pytest.raises(IdentityError) as error:
            _permission(role, action)
        assert error.value.status == 403


def test_public_dtos_cannot_serialize_credential_hash_or_raw_session(gateway_scope):
    context = AuthContext(
        user={"user_id": str(uuid4()), "username": "alice"},
        org={"org_id": gateway_scope.org_id, "name": "参考组织"},
        role="analyst",
        scope=gateway_scope,
        orgs=(),
    )
    session = SessionDTO(token="private-session-value", context=context)
    assert "private-session-value" not in session.model_dump_json()
    assert "private-session-value" not in repr(session)
    assert "password" not in context.model_dump_json()
    assert context.scope.model_dump(mode="json") == gateway_scope.model_dump(mode="json")
    assert digest(context.scope) == digest(gateway_scope)


def test_database_errors_never_include_sql_credentials_or_user_input():
    class Broken:
        def begin(self):
            raise OperationalError("password=SECRET", {"username": "PRIVATE"}, Exception("RAW"))

    with pytest.raises(IdentityError) as caught:
        IdentityStore(Broken()).authenticate("invalid")
    assert caught.value.code == "identity_unavailable"
    assert caught.value.status == 503
    assert "SECRET" not in str(caught.value)
    assert "PRIVATE" not in str(caught.value)
    assert caught.value.details == {}


@pytest.fixture
def account(postgres, gateway_scope):
    store = IdentityStore(postgres["engines"]["app"])
    username = "identity-" + uuid4().hex[:16]
    scope = gateway_scope.model_copy(update={"principal_id": username})
    store.create_organization(scope.org_id, "参考组织")
    user = store.create_user(username, "identity-password-very-long")
    store.grant(username, scope, "analyst")
    return store, username, scope, user


@pytest.mark.postgres
def test_session_hash_only_fixed_expiry_current_membership_and_logout(postgres, account):
    store, username, scope, _ = account
    session = store.login(username.upper(), "identity-password-very-long")
    token = session.token.get_secret_value()
    assert store.authenticate(token).scope == scope
    assert timedelta(minutes=59) < session.expires_at - datetime.now(UTC) <= timedelta(hours=1)
    with postgres["engines"]["owner"].connect() as connection:
        row = (
            connection.execute(
                sa.select(sessions).where(sessions.c.token_sha256 == token_hash(token))
            )
            .mappings()
            .one()
        )
        assert token not in str(dict(row))
    store.logout(token)
    store.logout(token)
    with pytest.raises(IdentityError):
        store.authenticate(token)


@pytest.mark.postgres
def test_invalid_credentials_org_unknown_and_disabled_have_identical_error(account):
    store, username, _, _ = account
    cases = [
        (username, "wrong", None),
        ("unknown-" + username, "wrong", None),
        (username, "identity-password-very-long", "not-a-membership"),
    ]
    errors = []
    for name, password, org in cases:
        with pytest.raises(IdentityError) as caught:
            store.login(name, password, org)
        errors.append((caught.value.code, str(caught.value), caught.value.status))
    store.disable_user(username)
    with pytest.raises(IdentityError) as caught:
        store.login(username, "identity-password-very-long")
    errors.append((caught.value.code, str(caught.value), caught.value.status))
    assert len(set(errors)) == 1


@pytest.mark.postgres
def test_account_lock_serializes_parallel_failures_and_blocks_correct_password(postgres, account):
    store, username, _, _ = account
    barrier = Barrier(MAX_LOGIN_FAILURES + 1)

    def attempt():
        barrier.wait()
        try:
            store.login(username, "wrong")
        except IdentityError as error:
            return error.code
        return "unexpected"

    with ThreadPoolExecutor(max_workers=MAX_LOGIN_FAILURES + 1) as executor:
        results = list(executor.map(lambda _: attempt(), range(MAX_LOGIN_FAILURES + 1)))
    assert results == ["unauthenticated"] * (MAX_LOGIN_FAILURES + 1)
    with postgres["engines"]["owner"].connect() as connection:
        rows = (
            connection.execute(
                sa.select(login_attempts).where(login_attempts.c.blocked_until.is_not(None))
            )
            .mappings()
            .all()
        )
        assert any(row["failures"] == MAX_LOGIN_FAILURES for row in rows)
    with pytest.raises(IdentityError, match="登录凭据无效"):
        store.login(username, "identity-password-very-long")


@pytest.mark.postgres
def test_switch_checks_membership_then_revokes_old_session(account):
    store, username, scope, _ = account
    initial = store.login(username, "identity-password-very-long")
    raw = initial.token.get_secret_value()
    with pytest.raises(IdentityError) as error:
        store.switch(raw, "not-a-membership")
    assert error.value.status == 403
    assert store.authenticate(raw).scope == scope
    other = scope.model_copy(update={"org_id": "org_background"})
    store.create_organization(other.org_id, "背景组织")
    store.grant(username, other, "viewer")
    switched = store.switch(raw, other.org_id)
    assert switched.context.role == "viewer"
    assert switched.context.scope == other
    assert len(switched.context.orgs) == 2
    with pytest.raises(IdentityError):
        store.authenticate(raw)
    assert store.authenticate(switched.token.get_secret_value()).org_id == other.org_id


@pytest.mark.postgres
@pytest.mark.parametrize("operation", ["disable", "reset", "revoke", "remove-member"])
def test_live_revocation_invalidates_session_and_delegation(postgres, account, operation):
    store, username, scope, _ = account
    raw = store.login(username, "identity-password-very-long").token.get_secret_value()
    delegation = store.delegate(scope)
    if operation == "disable":
        store.disable_user(username)
    elif operation == "reset":
        store.set_password(username, "reset-identity-password-long")
    elif operation == "revoke":
        store.revoke_user_sessions(username)
    else:
        store.remove_membership(username, scope.org_id)
    with pytest.raises(IdentityError):
        store.authenticate(raw)
    with postgres["engines"]["reader"].connect() as connection:
        assert (
            connection.scalar(
                sa.text("SELECT platform.resolve_identity_delegation(:token)"),
                {"token": delegation},
            )
            is None
        )


@pytest.mark.postgres
def test_role_changes_recheck_same_scope_and_revision_invalidates_old_delegation(postgres, account):
    store, username, scope, _ = account
    raw = store.login(username, "identity-password-very-long").token.get_secret_value()
    token = store.delegate(scope)
    store.grant(username, scope, "viewer")
    assert store.authenticate(raw).role == "viewer"
    assert store.authorize_scope(scope, "read").scope == scope
    assert store.authorize_binding(scope.principal_id, scope.org_id, digest(scope), "export")
    with pytest.raises(IdentityError) as changed_owner:
        store.grant(
            username, scope.model_copy(update={"principal_id": "different-owner"}), "viewer"
        )
    assert changed_owner.value.code == "identity_scope_invalid"
    with pytest.raises(IdentityError):
        store.authorize_scope(scope, "analyze")
    with postgres["engines"]["reader"].connect() as connection:
        assert (
            connection.scalar(
                sa.text("SELECT platform.resolve_identity_delegation(:token)"), {"token": token}
            )
            is None
        )


@pytest.mark.postgres
def test_reader_resolves_only_opaque_internal_capability_and_cannot_read_identity(
    postgres, account
):
    store, username, scope, _ = account
    browser_token = store.login(username, "identity-password-very-long").token.get_secret_value()
    delegation = store.delegate(scope)
    with postgres["engines"]["reader"].connect() as connection:
        resolve = sa.text("SELECT platform.resolve_identity_delegation(:token)")
        result = connection.scalar(resolve, {"token": delegation})
        assert result == {
            "scope": scope.model_dump(mode="json"),
            "scope_sha256": digest(scope),
            "role": "analyst",
        }
        assert connection.scalar(resolve, {"token": browser_token}) is None
        assert connection.scalar(resolve, {"token": "forged"}) is None
    for table in (
        "identity_users",
        "identity_memberships",
        "identity_sessions",
        "identity_delegations",
        "identity_login_attempts",
        "identity_organizations",
    ):
        with pytest.raises(DBAPIError):
            with postgres["engines"]["reader"].begin() as connection:
                connection.execute(sa.text(f"SELECT * FROM platform.{table}"))
    with pytest.raises(DBAPIError):
        with postgres["engines"]["app"].begin() as connection:
            connection.execute(sa.delete(sessions).where(sa.false()))


@pytest.mark.postgres
def test_expiration_and_scope_regrant_reject_stale_binding(postgres, account):
    store, username, scope, _ = account
    raw = store.login(username, "identity-password-very-long").token.get_secret_value()
    delegation = store.delegate(scope)
    with postgres["engines"]["owner"].begin() as connection:
        now = datetime.now(UTC)
        connection.execute(
            sa.update(sessions)
            .where(sessions.c.token_sha256 == token_hash(raw))
            .values(created_at=now - timedelta(hours=2), expires_at=now - timedelta(hours=1))
        )
        connection.execute(
            sa.update(delegations)
            .where(delegations.c.token_sha256 == token_hash(delegation))
            .values(created_at=now - timedelta(minutes=10), expires_at=now - timedelta(minutes=5))
        )
    with pytest.raises(IdentityError):
        store.authenticate(raw)
    with postgres["engines"]["reader"].connect() as connection:
        assert (
            connection.scalar(
                sa.text("SELECT platform.resolve_identity_delegation(:token)"),
                {"token": delegation},
            )
            is None
        )
    # Use a guaranteed catalog metric rather than a guessed external identifier.
    changed = scope.model_copy(update={"metric_ids": frozenset({sorted(scope.metric_ids)[0]})})
    store.grant(username, changed, "analyst")
    with pytest.raises(IdentityError):
        store.authorize_binding(scope.principal_id, scope.org_id, digest(scope))
    assert store.authorize_scope(changed).scope == changed


@pytest.mark.postgres
def test_bootstrap_is_atomic_private_and_never_reactivates_existing_grants(
    postgres, gateway_scope, tmp_path
):
    from datapilot.config import Settings
    from datapilot.identity.cli import bootstrap

    username = "bootstrap-" + uuid4().hex[:16]
    scope = gateway_scope.model_copy(update={"principal_id": username})
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    access_file = secrets_dir / "semantic-access.json"
    original = json.dumps(
        {
            "principals": [
                {
                    "token": "development-secret-value-" + "x" * 20,
                    "scope": scope.model_dump(mode="json"),
                }
            ]
        }
    ).encode()
    access_file.write_bytes(original)
    settings = Settings(data_dir=tmp_path, semantic_access_file=access_file, _env_file=None)
    store = IdentityStore(postgres["engines"]["app"])
    result = bootstrap(settings, store)
    assert result["created_users"] == 1 and result["secrets_printed"] is False
    from pathlib import Path

    password_file = Path(result["password_file"])
    assert password_file.resolve().is_relative_to(tmp_path)
    password = json.loads(password_file.read_text(encoding="utf-8"))["temporary_passwords"][
        username
    ]
    assert store.login(username, password).context.scope == scope
    store.grant(username, scope, "viewer")
    store.remove_membership(username, scope.org_id)
    second = bootstrap(settings, store)
    assert second["created_users"] == 0 and second["password_file"] is None
    assert access_file.read_bytes() == original
    with pytest.raises(IdentityError):
        store.login(username, password)

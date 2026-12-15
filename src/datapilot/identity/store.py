"""Live authorization, account-serialized login and opaque database credentials."""

import hashlib
import re
from datetime import timedelta
from functools import wraps
from uuid import uuid4

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError

from datapilot.identity.models import (
    AuthContext,
    IdentityError,
    MembershipDTO,
    OrgDTO,
    SessionDTO,
    UserDTO,
)
from datapilot.identity.passwords import hash_password, new_token, token_hash, verify_password
from datapilot.identity.policy import ROLE_ACTIONS
from datapilot.persistence.schema_identity import (
    delegations,
    login_attempts,
    memberships,
    organizations,
    sessions,
    users,
)
from datapilot.semantic.catalog import digest, load_catalog, validate_scope
from datapilot.semantic.models import TrustedScope

SESSION_TTL = timedelta(hours=1)
DELEGATION_TTL = timedelta(minutes=5)
LOGIN_WINDOW = timedelta(minutes=15)
MAX_LOGIN_FAILURES = 5


def _denied():
    return IdentityError("unauthenticated", "登录凭据无效或会话已失效")


def _safe_db(method):
    @wraps(method)
    def wrapped(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except SQLAlchemyError:
            raise IdentityError("identity_unavailable", "身份服务暂时不可用", status=503) from None

    return wrapped


def _username(value):
    if not isinstance(value, str):
        raise ValueError("invalid username")
    normalized = value.strip().casefold()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.@-]{0,63}", normalized):
        raise ValueError("invalid username")
    return normalized


def _hash(raw):
    try:
        return token_hash(raw)
    except ValueError:
        raise _denied() from None


def _permission(role, action):
    if action not in ROLE_ACTIONS.get(role, ()):
        raise IdentityError("identity_forbidden", "当前角色没有执行此操作的权限", status=403)


class IdentityStore:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _now(connection):
        return connection.scalar(sa.select(sa.func.clock_timestamp()))

    @staticmethod
    def _members(connection, user_id=None, org_id=None, principal_id=None):
        query = (
            sa.select(
                users.c.user_id,
                users.c.username,
                users.c.auth_epoch,
                organizations.c.org_id,
                organizations.c.name,
                memberships.c.role,
                memberships.c.scope,
                memberships.c.scope_sha256,
                memberships.c.revision,
            )
            .select_from(users.join(memberships).join(organizations))
            .where(users.c.active, organizations.c.active, memberships.c.active)
            .order_by(organizations.c.org_id)
        )
        if user_id is not None:
            query = query.where(users.c.user_id == user_id)
        if org_id is not None:
            query = query.where(organizations.c.org_id == org_id)
        if principal_id is not None:
            query = query.where(memberships.c.principal_id == principal_id)
        return connection.execute(query).mappings().all()

    def _context(self, connection, member, expires_at=None):
        try:
            scope = TrustedScope.model_validate(member["scope"])
        except (ValueError, TypeError):
            raise _denied() from None
        if digest(scope) != member["scope_sha256"]:
            raise _denied()
        orgs = self._members(connection, user_id=member["user_id"])
        return AuthContext(
            user=UserDTO(user_id=str(member["user_id"]), username=member["username"]),
            org=OrgDTO(org_id=member["org_id"], name=member["name"]),
            role=member["role"],
            scope=scope,
            orgs=tuple(
                MembershipDTO(org_id=m["org_id"], name=m["name"], role=m["role"]) for m in orgs
            ),
            expires_at=expires_at,
        )

    def _issue(self, connection, member):
        raw = new_token()
        now = self._now(connection)
        expires_at = now + SESSION_TTL
        connection.execute(
            sa.insert(sessions).values(
                token_sha256=token_hash(raw),
                user_id=member["user_id"],
                org_id=member["org_id"],
                user_epoch=member["auth_epoch"],
                created_at=now,
                expires_at=expires_at,
            )
        )
        return SessionDTO(token=raw, context=self._context(connection, member, expires_at))

    @_safe_db
    def login(self, username, password, org_id=None):
        try:
            name = _username(username)
        except ValueError:
            name = "!invalid"
        account = hashlib.sha256(name.encode()).hexdigest()
        result = None
        with self.engine.begin() as connection:
            now = self._now(connection)
            connection.execute(
                pg_insert(login_attempts)
                .values(
                    account_sha256=account,
                    window_start=now,
                    failures=0,
                )
                .on_conflict_do_nothing()
            )
            # The row lock spans the KDF and decision: parallel requests cannot
            # each read a stale counter and bypass the account limit.
            attempt = (
                connection.execute(
                    sa.select(login_attempts)
                    .where(login_attempts.c.account_sha256 == account)
                    .with_for_update()
                )
                .mappings()
                .one()
            )
            now = self._now(connection)
            blocked = attempt["blocked_until"] is not None and attempt["blocked_until"] > now
            failures = attempt["failures"]
            if not blocked and now >= attempt["window_start"] + LOGIN_WINDOW:
                failures = 0
                connection.execute(
                    sa.update(login_attempts)
                    .where(login_attempts.c.account_sha256 == account)
                    .values(window_start=now, failures=0, blocked_until=None)
                )
            user = (
                connection.execute(sa.select(users).where(users.c.username == name))
                .mappings()
                .first()
            )
            valid = verify_password(
                password, user["password_hash"] if user and not blocked else None
            )
            members = self._members(connection, user_id=user["user_id"]) if user else []
            selected = next((m for m in members if org_id is None or m["org_id"] == org_id), None)
            if valid and not blocked and user["active"] and selected is not None:
                connection.execute(
                    sa.update(login_attempts)
                    .where(login_attempts.c.account_sha256 == account)
                    .values(failures=0, window_start=now, blocked_until=None)
                )
                result = self._issue(connection, selected)
            elif not blocked:
                failures += 1
                connection.execute(
                    sa.update(login_attempts)
                    .where(login_attempts.c.account_sha256 == account)
                    .values(
                        failures=failures,
                        blocked_until=now + LOGIN_WINDOW
                        if failures >= MAX_LOGIN_FAILURES
                        else None,
                    )
                )
        # Raising inside the transaction would roll back the failed-attempt counter.
        if result is None:
            raise _denied()
        return result

    def _session(self, connection, raw_token, *, lock=False):
        query = sa.select(sessions).where(
            sessions.c.token_sha256 == _hash(raw_token),
            sessions.c.revoked_at.is_(None),
            sessions.c.expires_at > sa.func.clock_timestamp(),
        )
        if lock:
            query = query.with_for_update()
        session = connection.execute(query).mappings().first()
        if session is None:
            raise _denied()
        rows = self._members(connection, user_id=session["user_id"], org_id=session["org_id"])
        if not rows or rows[0]["auth_epoch"] != session["user_epoch"]:
            raise _denied()
        return session, rows[0]

    @_safe_db
    def authenticate(self, raw_token):
        with self.engine.begin() as connection:
            session, member = self._session(connection, raw_token)
            return self._context(connection, member, session["expires_at"])

    @_safe_db
    def switch(self, token, org_id):
        with self.engine.begin() as connection:
            session, _ = self._session(connection, token, lock=True)
            rows = self._members(connection, user_id=session["user_id"], org_id=org_id)
            if not rows:
                raise IdentityError(
                    "identity_forbidden", "当前用户没有目标组织的有效成员资格", status=403
                )
            connection.execute(
                sa.update(sessions)
                .where(sessions.c.token_sha256 == session["token_sha256"])
                .values(revoked_at=self._now(connection))
            )
            return self._issue(connection, rows[0])

    @_safe_db
    def logout(self, token):
        hashed = _hash(token)
        with self.engine.begin() as connection:
            connection.execute(
                sa.update(sessions)
                .where(sessions.c.token_sha256 == hashed, sessions.c.revoked_at.is_(None))
                .values(revoked_at=self._now(connection))
            )

    def _authorize(self, connection, scope, action):
        rows = self._members(connection, org_id=scope.org_id, principal_id=scope.principal_id)
        if not rows or rows[0]["scope_sha256"] != digest(scope):
            raise IdentityError("identity_forbidden", "数据授权已失效或发生变化", status=403)
        _permission(rows[0]["role"], action)
        return rows[0]

    @_safe_db
    def authorize_scope(self, scope, action="analyze"):
        with self.engine.begin() as connection:
            return self._context(connection, self._authorize(connection, scope, action))

    @_safe_db
    def authorize_binding(self, principal_id, org_id, scope_sha256, action="analyze"):
        """Rehydrate a queued job only when its original complete grant still matches."""
        with self.engine.begin() as connection:
            rows = self._members(connection, org_id=org_id, principal_id=principal_id)
            if not rows or rows[0]["scope_sha256"] != scope_sha256:
                raise IdentityError("identity_forbidden", "数据授权已失效或发生变化", status=403)
            _permission(rows[0]["role"], action)
            return self._context(connection, rows[0])

    @_safe_db
    def delegate(self, scope):
        with self.engine.begin() as connection:
            member = self._authorize(connection, scope, "read")
            raw, now = new_token(), self._now(connection)
            connection.execute(
                sa.insert(delegations).values(
                    token_sha256=token_hash(raw),
                    user_id=member["user_id"],
                    org_id=member["org_id"],
                    user_epoch=member["auth_epoch"],
                    member_revision=member["revision"],
                    scope_sha256=member["scope_sha256"],
                    created_at=now,
                    expires_at=now + DELEGATION_TTL,
                )
            )
            return raw

    @_safe_db
    def create_user(self, username, password):
        name, encoded = _username(username), hash_password(password)
        user_id = uuid4()
        with self.engine.begin() as connection:
            connection.execute(
                sa.insert(users).values(
                    user_id=user_id,
                    username=name,
                    password_hash=encoded,
                )
            )
        return UserDTO(user_id=str(user_id), username=name)

    @_safe_db
    def create_organization(self, org_id, name):
        if not isinstance(org_id, str) or not 1 <= len(org_id) <= 64:
            raise ValueError("invalid organization")
        if not isinstance(name, str) or not 1 <= len(name) <= 200:
            raise ValueError("invalid organization")
        with self.engine.begin() as connection:
            connection.execute(
                pg_insert(organizations).values(org_id=org_id, name=name).on_conflict_do_nothing()
            )

    @_safe_db
    def grant(self, username, scope, role="analyst"):
        _permission(role, "read")
        scope = TrustedScope.model_validate(scope)
        validate_scope(scope, load_catalog())
        with self.engine.begin() as connection:
            user_id = connection.scalar(
                sa.select(users.c.user_id).where(users.c.username == _username(username))
            )
            if user_id is None:
                raise IdentityError("identity_user_not_found", "用户不存在", status=404)
            previous = connection.scalar(
                sa.select(memberships.c.principal_id).where(
                    memberships.c.user_id == user_id, memberships.c.org_id == scope.org_id
                )
            )
            if previous is not None and previous != scope.principal_id:
                raise IdentityError(
                    "identity_scope_invalid", "已有成员的数据主体标识不能重新分配", status=422
                )
            values = dict(
                user_id=user_id,
                org_id=scope.org_id,
                principal_id=scope.principal_id,
                role=role,
                scope=scope.model_dump(mode="json"),
                scope_sha256=digest(scope),
                active=True,
            )
            connection.execute(
                pg_insert(memberships)
                .values(**values)
                .on_conflict_do_update(
                    index_elements=[memberships.c.user_id, memberships.c.org_id],
                    set_={
                        key: value
                        for key, value in values.items()
                        if key not in ("user_id", "org_id", "principal_id")
                    },
                )
            )

    @_safe_db
    def disable_user(self, username):
        with self.engine.begin() as connection:
            connection.execute(
                sa.update(users).where(users.c.username == _username(username)).values(active=False)
            )

    @_safe_db
    def set_password(self, username, password):
        encoded = hash_password(password)
        with self.engine.begin() as connection:
            connection.execute(
                sa.update(users)
                .where(users.c.username == _username(username))
                .values(password_hash=encoded)
            )

    @_safe_db
    def revoke_user_sessions(self, username):
        # Epoch invalidates sessions AND every outstanding delegation atomically.
        with self.engine.begin() as connection:
            connection.execute(
                sa.update(users)
                .where(users.c.username == _username(username))
                .values(auth_epoch=users.c.auth_epoch + 1)
            )

    @_safe_db
    def remove_membership(self, username, org_id):
        with self.engine.begin() as connection:
            user_id = sa.select(users.c.user_id).where(users.c.username == _username(username))
            connection.execute(
                sa.update(memberships)
                .where(
                    memberships.c.user_id == user_id.scalar_subquery(),
                    memberships.c.org_id == org_id,
                )
                .values(active=False)
            )

    @_safe_db
    def revoke_delegation(self, token):
        with self.engine.begin() as connection:
            connection.execute(
                sa.update(delegations)
                .where(delegations.c.token_sha256 == _hash(token))
                .values(revoked_at=self._now(connection))
            )

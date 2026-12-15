"""Local user sessions; identity and organization grants stay on the server."""

from functools import partial
from typing import Annotated

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import Field, SecretStr

from datapilot.identity.models import IdentityError
from datapilot.identity.store import IdentityStore
from datapilot.semantic.access import bearer, trusted_scope
from datapilot.semantic.models import Contract, TrustedScope

router = APIRouter(prefix="/api/v1/auth", tags=["identity"])
Scope = Annotated[TrustedScope, Depends(trusted_scope)]
Credential = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


class LoginInput(Contract):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=1024)
    org_id: str | None = Field(default=None, min_length=1, max_length=64)


class OrganizationInput(Contract):
    org_id: str = Field(min_length=1, max_length=64)


def _store(request):
    if request.app.state.settings.auth_mode != "database":
        raise IdentityError("identity_mode_unavailable", "当前为显式开发凭据模式", status=503)
    engine = request.app.state.db_engine
    if engine is None:
        raise IdentityError("identity_unavailable", "身份服务暂时不可用", status=503)
    return IdentityStore(engine)


def _token(credentials):
    if credentials is None:
        raise IdentityError("unauthenticated", "需要有效登录会话", status=401)
    return credentials.credentials


def public_identity(context):
    return context.model_dump(mode="json", include={"user", "org", "role", "scope", "orgs"})


def session_reply(value):
    return {
        "access_token": value.token.get_secret_value(),
        "token_type": "Bearer",
        "expires_at": value.context.expires_at.isoformat(),
        "identity": public_identity(value.context),
    }


@router.get("/config")
def config(request: Request):
    return {"mode": request.app.state.settings.auth_mode}


@router.post("/login")
async def login(body: LoginInput, request: Request):
    value = await anyio.to_thread.run_sync(
        partial(_store(request).login, body.username, body.password.get_secret_value(), body.org_id)
    )
    return session_reply(value)


@router.get("/me")
def me(request: Request, scope: Scope):
    context = getattr(request.state, "auth_context", None)
    if context is not None:
        return public_identity(context)
    # Explicit legacy mode has no revocable human login or organization switching.
    return {
        "user": {"user_id": scope.principal_id, "username": scope.principal_id},
        "org": {"org_id": scope.org_id, "name": scope.label},
        "role": "developer",
        "scope": scope.model_dump(mode="json"),
        "orgs": [{"org_id": scope.org_id, "name": scope.label, "role": "developer"}],
    }


@router.post("/organization")
async def organization(body: OrganizationInput, request: Request, credentials: Credential):
    value = await anyio.to_thread.run_sync(_store(request).switch, _token(credentials), body.org_id)
    return session_reply(value)


@router.post("/logout", status_code=204)
async def logout(request: Request, credentials: Credential):
    await anyio.to_thread.run_sync(_store(request).logout, _token(credentials))
    return Response(status_code=204)

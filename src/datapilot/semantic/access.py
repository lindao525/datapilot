"""Authenticate trusted identity; local tokens are an explicit compatibility mode."""

from hmac import compare_digest
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from datapilot.semantic.catalog import load_catalog, validate_scope
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import AccessFile

bearer = HTTPBearer(auto_error=False)


def load_access(path):
    if path is None:
        return ()
    config = AccessFile.model_validate_json(path.read_bytes())
    catalog = load_catalog()
    tokens = set()
    principals = set()
    for record in config.principals:
        token = record.token.get_secret_value()
        if len(token) < 32 or token in tokens or record.scope.principal_id in principals:
            raise ValueError("invalid local semantic access configuration")
        tokens.add(token)
        principals.add(record.scope.principal_id)
        validate_scope(record.scope, catalog)
    return config.principals


def trusted_scope(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
):
    return authenticate_request(request, credentials)


def authenticate_request(request, credentials):
    """Reauthenticate a request, including long-lived SSE observations."""
    settings = request.app.state.settings
    if getattr(settings, "auth_mode", "local_tokens") == "database":
        from datapilot.identity.models import IdentityError
        from datapilot.identity.policy import action_for_request, require_action
        from datapilot.identity.store import IdentityStore

        if credentials is None:
            raise SemanticError("unauthenticated", "需要有效的登录会话", status=401)
        try:
            context = IdentityStore(request.app.state.db_engine).authenticate(
                credentials.credentials
            )
            require_action(context, action_for_request(request))
        except IdentityError as exc:
            raise SemanticError(exc.code, exc.message, status=exc.status) from None
        except Exception:
            raise SemanticError("identity_unavailable", "身份服务暂时不可用", status=503) from None
        request.state.auth_context = context
        request.state.auth_token = credentials.credentials
        return context.scope
    try:
        # Local access files can change while the API and SSE connections live.
        # Never retain a revoked token until the next process restart.
        records = load_access(request.app.state.settings.semantic_access_file)
    except Exception:
        raise SemanticError(
            "semantic_access_not_configured", "本地语义访问配置暂时不可用", status=503
        ) from None
    if not records:
        raise SemanticError("semantic_access_not_configured", "本地语义访问尚未配置", status=503)
    if credentials is None:
        raise SemanticError("unauthenticated", "需要有效的本地开发访问凭据", status=401)
    # Never trust org/role claims in headers, query parameters, or model output.
    matched = None
    supplied = credentials.credentials.encode("utf-8")
    for record in records:
        if compare_digest(supplied, record.token.get_secret_value().encode("utf-8")):
            matched = record.scope
    if matched is None:
        raise SemanticError("unauthenticated", "需要有效的本地开发访问凭据", status=401)
    return matched


def authorize_runtime_scope(settings, engine, scope):
    """Admit new work using live grants, independently of the human session."""
    if getattr(settings, "auth_mode", "local_tokens") != "database":
        return
    from datapilot.identity.models import IdentityError
    from datapilot.identity.store import IdentityStore

    try:
        IdentityStore(engine).authorize_scope(scope, action="analyze")
    except IdentityError as exc:
        raise SemanticError(exc.code, exc.message, status=exc.status) from None

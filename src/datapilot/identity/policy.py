"""Operation roles are separate from the immutable data-scope digest."""

from datapilot.identity.models import IdentityError

ROLE_ACTIONS = {
    "viewer": frozenset({"read", "export"}),
    "analyst": frozenset({"read", "export", "analyze"}),
    "org_admin": frozenset({"read", "export", "analyze", "manage"}),
}


def require_action(context, action):
    if action not in ROLE_ACTIONS.get(context.role, frozenset()):
        raise IdentityError("identity_action_denied", "当前组织角色未获此操作权限", status=403)


def action_for_request(request):
    path = request.url.path
    if "/reports" in path:
        return "export"
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return "read"
    if path.startswith("/api/v1/semantic/") or path.startswith("/api/v1/auth/"):
        return "read"
    if path.endswith("/cancel"):
        return "read"
    return "analyze"

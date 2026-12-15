"""Private, project-local Redis credentials; no URLs containing passwords."""

import re

from datapilot.recovery.crypto import _private_path, _read_private, _root
from datapilot.semantic.errors import SemanticError


def load_password(settings, *, operations=False):
    try:
        name = "redis-ops-password.txt" if operations else "redis-password.txt"
        path = _private_path(_root(settings.data_dir), name)
        password = _read_private(path, limit=128).decode("ascii")
        if re.fullmatch(r"[A-Za-z0-9_-]{48,128}", password) is None:
            raise ValueError
        return password
    except Exception:
        raise SemanticError(
            "queue_credentials_unavailable", "队列凭据缺失或存储不安全", status=503
        ) from None

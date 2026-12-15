"""Explicit one-time preparation of this project's private recovery key."""

import json
from pathlib import Path

import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.recovery.crypto import Vault


def prepare(settings, engine):
    path = Path(settings.data_dir) / "secrets/recovery.key"
    if path.exists() or path.is_symlink():
        vault = Vault(settings.data_dir)
        return {"status": "prepared", "key_created": False, "key_id": vault.key_id}
    with engine.connect() as connection:
        count = connection.scalar(sa.select(sa.func.count()).select_from(analysis_jobs))
    if count:
        raise RuntimeError("Restore the original recovery key; replacement is forbidden")
    vault = Vault.prepare(settings.data_dir)
    return {"status": "prepared", "key_created": True, "key_id": vault.key_id}


if __name__ == "__main__":
    engine = None
    try:
        settings = Settings()
        engine = engine_for(settings.database_url.get_secret_value())
        print(json.dumps(prepare(settings, engine)))
    except Exception:
        print(json.dumps({"status": "failed", "code": "recovery_key_preparation_failed"}))
        raise SystemExit(1) from None
    finally:
        if engine is not None:
            engine.dispose()

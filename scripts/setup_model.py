"""Authorized two-field reuse only. Never print, replace, or load foreign runtime settings."""

import json
from pathlib import Path

from dotenv import dotenv_values

from datapilot.config import Settings
from datapilot.model.settings import ModelCredential, load_credential


def main():
    settings = Settings()
    path = settings.data_dir / "secrets/model-local.json"
    if path.exists():
        load_credential(settings.data_dir)
        print('{"status":"existing_config_validated"}')
        return
    values = dotenv_values(Path("D:/Project/cr/docmind/.env"), interpolate=False)
    credential = ModelCredential(
        host=(values.get("DOCMIND_MODEL_API_HOST") or "").rstrip("/"),
        api_key=values.get("DOCMIND_MODEL_API_KEY") or "",
    )
    with path.open("x", encoding="utf-8") as output:
        json.dump(
            {"host": credential.host, "api_key": credential.api_key.get_secret_value()}, output
        )
    print('{"status":"private_configuration_prepared","fields_reused":2}')


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Model configuration unavailable; no private values displayed") from None

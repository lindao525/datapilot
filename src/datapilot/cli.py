"""Run with `uv run --locked datapilot` from the project root."""

import sys

import uvicorn
from pydantic import ValidationError

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.logging_config import build_log_config
from datapilot.storage import initialize_storage


def main() -> None:
    try:
        settings = Settings()
        paths = initialize_storage(settings.data_dir)
    except ValidationError as exc:
        # Print names and error categories, never configuration input values.
        fields = ", ".join(
            f"{'.'.join(map(str, error['loc']))} ({error['type']})"
            for error in exc.errors(include_input=False, include_context=False)
        )
        print(f"DataPilot configuration invalid: {fields}", file=sys.stderr)
        raise SystemExit(2) from None
    except OSError:
        print(
            "DataPilot storage initialization failed; check directory and permissions",
            file=sys.stderr,
        )
        raise SystemExit(2) from None

    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        log_config=build_log_config(paths["logs"], settings.log_level),
        access_log=False,
    )


if __name__ == "__main__":
    main()

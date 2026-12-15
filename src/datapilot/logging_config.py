"""Console and bounded file logging for the service entry point."""

from pathlib import Path
from typing import Any


def build_log_config(log_dir: Path, level: str, *, component: str = "api") -> dict[str, Any]:
    if component not in {"api", "worker"}:
        raise ValueError("unapproved logging component")
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {"()": "datapilot.observability.logging.SafeJSONFormatter"},
        },
        "handlers": {
            "console": {
                "class": "datapilot.observability.logging.SafeStreamHandler",
                "formatter": "default",
                "stream": "ext://sys.stderr",
            },
            "file": {
                "class": "datapilot.observability.logging.SafeRotatingFileHandler",
                "formatter": "default",
                "filename": str(log_dir / f"{component}.log"),
                "maxBytes": 5 * 1024 * 1024,
                "backupCount": 3,
                "encoding": "utf-8",
            },
        },
        "loggers": {
            name: {"handlers": ["console", "file"], "level": level, "propagate": False}
            for name in ("datapilot", "uvicorn", "uvicorn.error")
        },
        "root": {"handlers": ["console", "file"], "level": level},
    }

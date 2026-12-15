"""Bounded local audit: fixed keys, no tool arguments, SQL, result bodies or exceptions."""

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from datapilot.query.execute import json_bytes


class StrictHandler(RotatingFileHandler):
    def handleError(self, record):
        raise OSError("MCP audit storage unavailable") from None


class AuditLog:
    def __init__(self, log_dir: Path):
        # Multiple stdio identities may run in parallel; rotation has one owner per file.
        path = log_dir / f"mcp-tools-{os.getpid()}.jsonl"
        if path.resolve().parent != log_dir.resolve():
            raise OSError("MCP audit path escapes log directory")
        self.handler = StrictHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        self.handler.setFormatter(logging.Formatter("%(message)s"))

    def __call__(self, event):
        self.handler.handle(
            logging.LogRecord(
                "datapilot.mcp.audit", logging.INFO, "", 0, json_bytes(event).decode(), (), None
            )
        )

    def close(self):
        self.handler.close()

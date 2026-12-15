"""Owned lesson 16 API and one scoped, cooperative receipt-boundary pause.

This helper never kills a process, cancels HTTP, mutates leases or substitutes a
model. Ordinary cases use datapilot.tasks.cli. The explicit worker role pauses
only the initial settled model receipt of the specified real acceptance task.
"""

import argparse
import asyncio
import json
import logging.config
import os
from pathlib import Path
from uuid import UUID

import uvicorn

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.logging_config import build_log_config
from datapilot.recovery.service import DurablePlanningService
from datapilot.storage import initialize_storage
from datapilot.tasks.cli import run_worker


def atomic_json(path, payload):
    temporary = path.with_suffix(".pending.json")
    with temporary.open("x", encoding="utf-8") as target:
        json.dump(payload, target, ensure_ascii=False)
        target.flush()
        os.fsync(target.fileno())
    temporary.replace(path)


async def main(arguments):
    settings = Settings()
    control = arguments.control_dir.resolve()
    approved = (settings.data_dir / "verification").resolve()
    if (
        control == approved
        or not control.is_relative_to(approved)
        or control.drive.upper() != "D:"
        or control.is_symlink()
        or control.is_junction()
    ):
        raise ValueError("control directory must be inside project D-drive verification")
    control.mkdir(parents=True, exist_ok=True)
    if (control / "stop").exists():
        raise ValueError("control already stopped")
    if arguments.role == "worker-soft-pause":
        if not arguments.allow_real_model_soft_pause or arguments.query_id is None:
            raise ValueError("real receipt pause requires explicit flag and scoped query UUID")
        arguments.query_id = str(UUID(arguments.query_id))
    paths = initialize_storage(settings.data_dir)
    logging.config.dictConfig(build_log_config(paths["logs"], settings.log_level))
    identity = {"pid": os.getpid(), "parent_pid": os.getppid(), "control": control.name}
    atomic_json(control / "startup.json", identity)
    stop, fired = asyncio.Event(), False

    async def soft_pause(event, metadata):
        nonlocal fired
        if (
            fired
            or event != "model_receipt_saved"
            or metadata.get("query_id") != arguments.query_id
            or metadata.get("op_key") != "model:initial"
        ):
            return
        fired = True
        atomic_json(
            control / "pause-marker.json",
            {
                **identity,
                "event": event,
                "query_id": arguments.query_id,
                "op_key": "model:initial",
                "model_call_id": metadata["model_call_id"],
            },
        )
        # The graph heartbeat continues. Release or graceful stop always lets
        # the actual operation lifetime return and cancellation settle safely.
        while not (control / "release").exists() and not stop.is_set():
            await asyncio.sleep(0.05)

    def service_factory(config, engine, *, store):
        return DurablePlanningService(config, engine, store=store, hook=soft_pause)

    async def watch(server=None):
        while not stop.is_set():
            if (control / "stop").exists():
                stop.set()
                if server is not None:
                    server.should_exit = True
                return
            await asyncio.sleep(0.1)

    if arguments.role == "api":
        if arguments.port is None:
            raise ValueError("API port required")
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(settings),
                host="127.0.0.1",
                port=arguments.port,
                access_log=False,
                log_config=build_log_config(paths["logs"], settings.log_level),
            )
        )
        watcher = asyncio.create_task(watch(server))
        try:
            await server.serve()
        finally:
            stop.set()
            await watcher
    else:
        watcher = asyncio.create_task(watch())
        try:
            await run_worker(
                settings,
                stop=stop,
                service_factory=service_factory,
                install_signals=False,
            )
        finally:
            stop.set()
            await watcher


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("api", "worker-soft-pause"), required=True)
    parser.add_argument("--control-dir", type=Path, required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--query-id")
    parser.add_argument("--allow-real-model-soft-pause", action="store_true")
    try:
        asyncio.run(main(parser.parse_args()))
    except Exception as error:
        print(
            json.dumps({"status": "helper_failed", "error_type": type(error).__name__}), flush=True
        )
        raise SystemExit(1) from None

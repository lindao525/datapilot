"""Owned API/fake-worker processes for the explicit lesson 15 acceptance driver.

Production workers use the ordinary datapilot.tasks.cli entry point. Only isolated
datapilot_test experiments inject hooks; this module never kills a process itself.
"""

import argparse
import asyncio
import json
import logging.config
import os
from pathlib import Path

import uvicorn
from recovery_demo_worker import FAKE_BEARER, FAKE_KEY, fake_model

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.logging_config import build_log_config
from datapilot.persistence.local import engine_for
from datapilot.recovery.service import DurablePlanningService
from datapilot.storage import initialize_storage
from datapilot.tasks.broker import StreamBroker
from datapilot.tasks.cli import run_worker
from datapilot.tasks.store import QueueStore


def atomic_json(path, value):
    temporary = path.with_suffix(".pending.json")
    with temporary.open("x", encoding="utf-8") as output:
        json.dump(value, output, ensure_ascii=False, default=str)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


def guard_isolated(settings):
    if settings.environment != "test" or not settings.data_dir.name.startswith("15-isolated-"):
        raise ValueError("fault hooks require a dedicated lesson 15 test directory")
    for field in ("database_url", "analytics_database_url"):
        engine = engine_for(getattr(settings, field).get_secret_value())
        try:
            with engine.connect() as connection:
                if (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    != "datapilot_test"
                ):
                    raise ValueError("fault hooks refuse every database except datapilot_test")
        finally:
            engine.dispose()
    credential = json.loads((settings.data_dir / "secrets/model-local.json").read_text("utf-8"))
    access = json.loads(settings.semantic_access_file.read_text("utf-8"))
    if credential["api_key"] != FAKE_KEY or any(
        item["token"] != FAKE_BEARER for item in access["principals"]
    ):
        raise ValueError("fault hooks refuse real model or user credentials")


async def main(arguments):
    settings = Settings()
    control = arguments.control_dir.resolve()
    approved = (settings.data_dir / "verification").resolve()
    if not control.is_relative_to(approved) or control == approved:
        raise ValueError("control directory must be under project data/verification")
    if control.drive.upper() != "D:":
        raise ValueError("experiment files must remain on D drive")
    control.mkdir(parents=True, exist_ok=True)
    if (control / "stop").exists():
        raise ValueError("control directory has already stopped")
    if arguments.role != "api" or arguments.crash_point:
        if not arguments.fake_model:
            raise ValueError("injected worker requires explicit fake model mode")
        guard_isolated(settings)
    paths = initialize_storage(settings.data_dir)
    logging.config.dictConfig(build_log_config(paths["logs"], settings.log_level))
    identity = {"pid": os.getpid(), "parent_pid": os.getppid(), "control": control.name}
    atomic_json(control / "startup.json", identity)
    fired = False

    async def suspend(event, metadata):
        nonlocal fired
        if event == arguments.crash_point and not fired:
            if event == "model_receipt_saved" and metadata.get("op_key") != "model:initial":
                return
            fired = True
            atomic_json(control / "crash-marker.json", {**identity, "event": event, **metadata})
            # Parent checks marker, Popen argv, PID and direct-parent relation.
            await asyncio.Event().wait()

    class FaultBroker(StreamBroker):
        async def receive(self, consumer, block_ms=1000):
            if arguments.crash_point in {"before_publish", "after_xadd"}:
                # Exercise only the publisher gap. The independent consumer must
                # not race ahead into a model request before the parent kills us.
                await asyncio.Event().wait()
            return await super().receive(consumer, block_ms)

        async def reclaim(self, consumer, min_idle_ms=45000):
            if arguments.crash_point in {"before_publish", "after_xadd"}:
                return []
            return await super().reclaim(consumer, min_idle_ms)

        async def publish(self, dispatch_id):
            await suspend("before_publish", {"dispatch_id": dispatch_id})
            redis_id = await super().publish(dispatch_id)
            await suspend("after_xadd", {"dispatch_id": dispatch_id, "redis_id": redis_id})
            return redis_id

    def service_factory(config, engine, *, store):
        return DurablePlanningService(
            config,
            engine,
            store=store,
            model_factory=fake_model,
            hook=suspend if arguments.crash_point else None,
        )

    stop = asyncio.Event()

    async def stop_watcher(server=None):
        while not stop.is_set():
            if (control / "stop").exists():
                stop.set()
                if server is not None:
                    server.should_exit = True
                return
            await asyncio.sleep(0.1)

    if arguments.role == "api":
        if arguments.port is None:
            raise ValueError("API requires a port")
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(settings),
                host="127.0.0.1",
                port=arguments.port,
                log_config=build_log_config(paths["logs"], settings.log_level),
                access_log=False,
            )
        )
        watcher = asyncio.create_task(stop_watcher(server))
        try:
            await server.serve()
        finally:
            stop.set()
            await watcher
    elif arguments.role == "publish":
        engine = engine_for(settings.database_url.get_secret_value())
        broker = FaultBroker(settings)
        try:
            await broker.ensure()
            for row in QueueStore(engine).ready():
                identifier = str(row["dispatch_id"])
                redis_id = await broker.publish(identifier)
                QueueStore(engine).published(identifier, redis_id)
                atomic_json(
                    control / "published.json",
                    {**identity, "dispatch_id": identifier, "redis_id": redis_id},
                )
        finally:
            await broker.close()
            engine.dispose()
    else:
        watcher = asyncio.create_task(stop_watcher())
        try:
            await run_worker(
                settings,
                stop=stop,
                broker_factory=FaultBroker,
                service_factory=service_factory,
                install_signals=False,
            )
        finally:
            stop.set()
            await watcher


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("api", "worker", "publish"), required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--control-dir", type=Path, required=True)
    parser.add_argument("--fake-model", action="store_true")
    parser.add_argument(
        "--crash-point", choices=("model_receipt_saved", "before_publish", "after_xadd")
    )
    try:
        asyncio.run(main(parser.parse_args()))
    except Exception as error:
        print(
            json.dumps({"status": "helper_failed", "error_type": type(error).__name__}), flush=True
        )
        raise SystemExit(1) from None

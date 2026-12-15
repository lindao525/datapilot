"""Independent worker process: `uv run --locked datapilot-worker`."""

import argparse
import asyncio
import json
import logging.config
import os
import signal
import sys
from pathlib import Path

from pydantic import ValidationError

from datapilot.config import Settings
from datapilot.logging_config import build_log_config
from datapilot.model.settings import load_credential
from datapilot.observability import close_recorders
from datapilot.persistence.runtime import create_runtime_engine, probe_database
from datapilot.recovery.crypto import Vault
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.access import load_access
from datapilot.semantic.errors import SemanticError
from datapilot.storage import initialize_storage
from datapilot.tasks.broker import StreamBroker
from datapilot.tasks.control import InteractiveStore
from datapilot.tasks.worker import TaskWorker, _call, _pause


def _signals(stop):
    """Windows Proactor loops need the standard-library signal fallback."""
    loop = asyncio.get_running_loop()
    previous, installed = {}, []
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous[signum] = signal.getsignal(signum)
        try:
            loop.add_signal_handler(signum, stop.set)
            installed.append(signum)
        except (NotImplementedError, RuntimeError):
            signal.signal(signum, lambda *_: loop.call_soon_threadsafe(stop.set))

    def restore():
        for signum in installed:
            loop.remove_signal_handler(signum)
        for signum, handler in previous.items():
            signal.signal(signum, handler)

    return restore


def validate_worker(settings):
    if not (settings.queue_enabled and settings.database_enabled and settings.model_enabled):
        raise ValueError("worker requires queue, database and model to be enabled")
    if settings.auth_mode == "local_tokens" and not load_access(settings.semantic_access_file):
        raise ValueError("worker requires trusted access configuration")
    # Validation reads existing private files only; it never prepares/replaces keys
    # and never sends a model request.
    Vault(settings.data_dir)
    load_credential(settings.data_dir)


def _verification_path(settings, value):
    if value is None:
        return None
    candidate = Path(value)
    root = (settings.data_dir / "verification").resolve()
    if (
        not root.is_relative_to(settings.data_dir.resolve())
        or not candidate.is_absolute()
        or not candidate.resolve().is_relative_to(root)
        or candidate.resolve() == root
        or not candidate.parent.is_dir()
        or candidate.is_symlink()
        or candidate.is_junction()
    ):
        raise ValueError("worker control files must stay inside project verification storage")
    return candidate.resolve()


async def _watch_stop_file(path, stop):
    while not stop.is_set():
        try:
            exists = await _call(path.exists)
        except OSError:
            logging.getLogger(__name__).warning("Worker stop marker unavailable; draining tasks")
            stop.set()
            return
        if exists:
            stop.set()
            return
        await _pause(stop, 0.1)


async def run_worker(
    settings,
    *,
    concurrency=1,
    stop=None,
    engine_factory=create_runtime_engine,
    store_factory=InteractiveStore,
    broker_factory=StreamBroker,
    service_factory=DurablePlanningService,
    worker_factory=TaskWorker,
    validate=validate_worker,
    probe=probe_database,
    install_signals=True,
    stop_file=None,
    identity_file=None,
):
    """Own and release the pool/Redis even on startup errors; factories aid fault tests."""
    await _call(validate, settings)
    stop_file = _verification_path(settings, stop_file)
    identity_file = _verification_path(settings, identity_file)
    if stop_file is not None and stop_file == identity_file:
        raise ValueError("worker control file paths must differ")
    if stop_file is not None and stop_file.exists():
        raise ValueError("worker stop file already exists")
    engine, broker = None, None
    restore, watcher = None, None
    stop = stop if stop is not None else asyncio.Event()
    try:
        engine = await _call(engine_factory, settings)
        await _call(probe, engine)
        store = store_factory(engine)
        broker = broker_factory(settings)
        service = service_factory(settings, engine, store=store)
        worker = worker_factory(settings, store, broker, service, concurrency=concurrency)
        if identity_file is not None:
            # Exclusive creation preserves previous verification evidence instead
            # of silently replacing it when a process is started twice.
            with identity_file.open("x", encoding="utf-8") as target:
                json.dump(
                    {"pid": os.getpid(), "parent_pid": os.getppid(), "worker_id": worker.worker_id},
                    target,
                )
        if install_signals:
            restore = _signals(stop)
        if stop_file is not None:
            watcher = asyncio.create_task(_watch_stop_file(stop_file, stop))
        await worker.run(stop)
    finally:
        stop.set()
        if watcher is not None:
            await watcher
        if restore is not None:
            restore()
        try:
            if broker is not None:
                await broker.close()
        finally:
            if engine is not None:
                await _call(close_recorders, engine)
                await _call(engine.dispose)


def main(argv=None):
    parser = argparse.ArgumentParser(description="DataPilot durable analysis task worker")
    parser.add_argument("--concurrency", type=int, choices=(1, 2), default=1)
    parser.add_argument(
        "--stop-file", type=Path, help="absolute stop marker inside project data/verification"
    )
    parser.add_argument(
        "--identity-file",
        type=Path,
        help="exclusive process identity file inside project data/verification",
    )
    arguments = parser.parse_args(argv)
    try:
        settings = Settings()
        paths = initialize_storage(settings.data_dir)
        logging.config.dictConfig(
            build_log_config(paths["logs"], settings.log_level, component="worker")
        )
        asyncio.run(
            run_worker(
                settings,
                concurrency=arguments.concurrency,
                stop_file=arguments.stop_file,
                identity_file=arguments.identity_file,
            )
        )
    except ValidationError as error:
        fields = ", ".join(
            f"{'.'.join(map(str, item['loc']))} ({item['type']})"
            for item in error.errors(include_input=False, include_context=False)
        )
        print(f"DataPilot worker configuration invalid: {fields}", file=sys.stderr)
        raise SystemExit(2) from None
    except (SemanticError, ValueError, OSError):
        print(
            "DataPilot worker startup failed; check project configuration and services",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        # Signals during execution are intercepted above and drain; this handles
        # an interrupt before the asynchronous worker has started.
        raise SystemExit(130) from None
    except Exception:
        print(
            "DataPilot worker stopped unexpectedly; inspect sanitized project logs", file=sys.stderr
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()

"""Process-local recovery fault hooks for the explicit stage 14 experiment only.

This helper is deliberately outside production configuration. It serves the ordinary
HTTP API and injects a single controlled suspension, then exits through Uvicorn's
normal shutdown when the parent writes its private stop file.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path

import uvicorn

from datapilot.api import recovery
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.logging_config import build_log_config
from datapilot.model.provider import ModelService
from datapilot.persistence.local import engine_for
from datapilot.recovery.runtime import RecoveryInterrupted
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.catalog import CURRENT_VERSION
from datapilot.storage import initialize_storage

FAKE_KEY = "stage14-isolated-http-key-never-a-provider-credential"
FAKE_BEARER = "stage14-isolated-bearer-never-a-real-user-token-00000000"


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument(
        "--mode", choices=("normal", "pause", "receipt", "tool", "finalize"), default="normal"
    )
    result.add_argument("--port", type=int, required=True)
    result.add_argument("--control-dir", type=Path, required=True)
    result.add_argument("--fake-model", action="store_true")
    result.add_argument("--crash-point", choices=("model_receipt_saved", "after_finalize"))
    return result


def fake_model(settings, engine):
    """Simulate only provider HTTP; reserve, settle, recovery and MCP remain real."""
    import httpx2

    def dispatch(request):
        context = json.loads(json.loads(request.content)["input"]["messages"][1]["content"])[
            "execution_context"
        ]
        phase = context["phase"]
        with (settings.data_dir / "verification/fake-http-dispatch.jsonl").open(
            "a", encoding="utf-8"
        ) as output:
            output.write(json.dumps({"pid": os.getpid(), "phase": phase}) + "\n")
            output.flush()
            os.fsync(output.fileno())
        if phase == "initial":
            steps = [
                {
                    "step_id": "s1",
                    "tool": "query_metrics",
                    "depends_on": [],
                    "request": {
                        "catalog_version": CURRENT_VERSION,
                        "metrics": ["net_sales"],
                        "period": {
                            "kind": "calendar_month",
                            "start": "2026-09-01",
                            "end": "2026-10-01",
                        },
                        "group_by": ["channel"],
                    },
                }
            ]
            decision = {"outcome": "plan", "steps": steps, "clarification": None}
        else:
            decision = {"outcome": "complete", "steps": [], "clarification": None}
        return httpx2.Response(
            200,
            json={
                "request_id": "stage14-fake-" + phase,
                "usage": {"input_tokens": 100, "output_tokens": 50},
                "output": {
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(decision),
                            },
                        }
                    ]
                },
            },
        )

    model = ModelService(settings, engine, transport=httpx2.MockTransport(dispatch))
    if model.credential.api_key.get_secret_value() != FAKE_KEY:
        raise RuntimeError("isolated worker refuses a real model credential")
    return model


def guard_isolated(settings):
    """Check actual connection targets before any isolated fault injection."""
    if settings.environment != "test" or not settings.data_dir.name.startswith("14-isolated-"):
        raise ValueError("isolated fault worker requires a dedicated test directory")
    for field in ("database_url", "analytics_database_url"):
        engine = engine_for(getattr(settings, field).get_secret_value())
        try:
            with engine.connect() as connection:
                if (
                    connection.exec_driver_sql("SELECT current_database()").scalar_one()
                    != "datapilot_test"
                ):
                    raise ValueError("isolated fault worker requires datapilot_test")
        finally:
            engine.dispose()
    config = json.loads(
        (settings.data_dir / "secrets/model-local.json").read_text(encoding="utf-8")
    )
    access = json.loads(settings.semantic_access_file.read_text(encoding="utf-8"))
    if config["api_key"] != FAKE_KEY or any(
        r["token"] != FAKE_BEARER for r in access["principals"]
    ):
        raise ValueError("isolated fault worker requires fake credentials")


async def serve(args):
    settings = Settings()
    if args.crash_point and not args.fake_model:
        raise ValueError("hard crash hooks are restricted to the isolated fake HTTP experiment")
    if args.fake_model:
        guard_isolated(settings)
    control = args.control_dir.resolve()
    approved = (settings.data_dir / "tmp").resolve()
    if not control.is_relative_to(approved) or control == approved:
        raise ValueError("experiment control directory must be inside project data/tmp")
    control.mkdir(parents=True, exist_ok=True)
    if (control / "stop").exists():
        raise ValueError("experiment control directory has already been stopped")
    paths = initialize_storage(settings.data_dir)
    startup = {
        "pid": os.getpid(),
        "parent_pid": os.getppid(),
        "control": control.name,
    }
    pending_startup = control / "startup.pending.json"
    with pending_startup.open("x", encoding="utf-8") as output:
        json.dump(startup, output)
        output.flush()
        os.fsync(output.fileno())
    pending_startup.replace(control / "startup.json")
    fired = False

    async def hook(event, metadata):
        nonlocal fired
        crash_matches = args.crash_point == event and (
            event != "model_receipt_saved" or metadata.get("op_key") == "model:initial"
        )
        if crash_matches and not fired:
            fired = True
            marker = {
                "pid": os.getpid(),
                "parent_pid": os.getppid(),
                "control": control.name,
                "event": event,
                **metadata,
            }
            pending_marker = control / "crash-marker.pending.json"
            with pending_marker.open("x", encoding="utf-8") as output:
                json.dump(marker, output)
                output.flush()
                os.fsync(output.fileno())
            pending_marker.replace(control / "crash-marker.json")
            # The parent verifies this marker against its own Popen before killing.
            await asyncio.Event().wait()
        matches = (
            (
                args.mode == "receipt"
                and event == "model_receipt_saved"
                and metadata.get("op_key") == "model:initial"
            )
            or (
                args.mode == "tool"
                and event == "tool_result_saved"
                and metadata.get("op_key") == "tool:s1:query_metrics"
            )
            or (args.mode == "finalize" and event == "before_finalize")
        )
        if matches and not fired:
            fired = True
            (control / "interrupted.json").write_text(
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "parent_pid": os.getppid(),
                        "control": control.name,
                        "event": event,
                        **metadata,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            raise RecoveryInterrupted("demo_interrupted")

    def factory(config, engine):
        return DurablePlanningService(
            config,
            engine,
            model_factory=fake_model if args.fake_model else None,
            hook=hook if args.crash_point or args.mode in {"receipt", "tool", "finalize"} else None,
            pause_after=["execute"] if args.mode == "pause" else None,
        )

    # Replace only the API module's service symbol in this disposable process.
    recovery.DurablePlanningService = factory
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(settings),
            host="127.0.0.1",
            port=args.port,
            log_config=build_log_config(paths["logs"], settings.log_level),
            access_log=False,
        )
    )

    async def stop_watcher():
        while not server.should_exit:
            if (control / "stop").exists():
                server.should_exit = True
                return
            await asyncio.sleep(0.1)

    watcher = asyncio.create_task(stop_watcher())
    try:
        await server.serve()
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(serve(parser().parse_args()))

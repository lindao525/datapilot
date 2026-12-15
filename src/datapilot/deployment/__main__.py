"""Fixed container commands; never an arbitrary command or migration gateway."""

import argparse
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description="DataPilot private Compose runtime")
    parser.add_argument("command", choices=("api", "worker", "health-api", "health-worker"))
    arguments = parser.parse_args(argv)
    if arguments.command.startswith("health-"):
        from datapilot.deployment.health import api_healthy, deployed_worker_healthy

        healthy = api_healthy() if arguments.command == "health-api" else deployed_worker_healthy()
        raise SystemExit(0 if healthy else 1)
    try:
        from datapilot.deployment.bootstrap import configure_runtime

        settings = configure_runtime()
        if arguments.command == "api":
            from datapilot.cli import main as run_api

            run_api()
        else:
            if settings.restore_quarantine:
                raise ValueError("restore quarantine never starts a worker")
            import asyncio
            import logging.config

            from datapilot.deployment.worker import DeploymentWorker
            from datapilot.logging_config import build_log_config
            from datapilot.storage import initialize_storage
            from datapilot.tasks.cli import run_worker

            paths = initialize_storage(settings.data_dir)
            logging.config.dictConfig(
                build_log_config(paths["logs"], settings.log_level, component="worker")
            )
            asyncio.run(run_worker(settings, worker_factory=DeploymentWorker))
    except Exception:
        # Exception text can contain configuration values. Keep startup fail-closed.
        print("DataPilot deployment failed: check private runtime configuration", file=sys.stderr)
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()

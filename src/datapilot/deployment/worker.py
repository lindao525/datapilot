"""Worker execution instrumentation; deliberately excluded from health CLI imports."""

from datapilot.deployment.health import heartbeat_path, write_heartbeat
from datapilot.tasks.worker import TaskWorker


class DeploymentWorker(TaskWorker):
    async def publish_once(self):
        count = await super().publish_once()
        # Success means Redis stream/group plus PostgreSQL outbox query worked.
        write_heartbeat(heartbeat_path(self.settings), self.worker_id)
        return count

    async def run(self, stop=None):
        path = heartbeat_path(self.settings)
        path.unlink(missing_ok=True)
        try:
            return await super().run(stop)
        finally:
            path.unlink(missing_ok=True)

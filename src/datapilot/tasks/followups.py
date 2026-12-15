"""Create a clarification child and its immutable parent link in the outbox transaction."""

import sqlalchemy as sa

from datapilot.analysis.journal import QueryJournal
from datapilot.persistence.schema_interactions import task_followups
from datapilot.persistence.schema_queries import query_runs
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import InteractiveStore
from datapilot.tasks.store import _id


class FollowupStore(InteractiveStore):
    def __init__(self, engine, parent_query_id):
        super().__init__(engine)
        self.parent_query_id = _id(parent_query_id)

    def _on_created(self, connection, row, scope):
        self._visible(connection, self.parent_query_id, scope)
        result = connection.scalar(
            sa.select(query_runs.c.result).where(QueryJournal._owned(self.parent_query_id, scope))
        )
        if result is None or result["status"] != "clarification_required":
            raise SemanticError("task_not_clarification", "此任务不需要补充信息", status=409)
        super()._on_created(connection, row, scope)
        connection.execute(
            sa.insert(task_followups).values(
                child_query_id=row["query_id"], parent_query_id=self.parent_query_id
            )
        )

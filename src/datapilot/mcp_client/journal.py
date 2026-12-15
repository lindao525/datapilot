"""Platform app credentials write call metadata; reader credentials never enter this layer."""

from uuid import UUID

import sqlalchemy as sa

from datapilot.persistence.schema_tools import call_events
from datapilot.semantic.catalog import digest


class CallJournal:
    def __init__(self, engine):
        self.engine = engine

    def append(self, event):
        with self.engine.begin() as connection:
            if connection.exec_driver_sql("SELECT current_user").scalar_one() != "datapilot_app":
                raise ValueError("client journal requires the platform app role")
            connection.execute(sa.insert(call_events).values(**event))

    def read(self, client_call_id, scope):
        with self.engine.connect() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    sa.select(call_events)
                    .where(
                        call_events.c.client_call_id == UUID(str(client_call_id)),
                        call_events.c.principal_id == scope.principal_id,
                        call_events.c.org_id == scope.org_id,
                        call_events.c.scope_sha256 == digest(scope),
                    )
                    .order_by(call_events.c.phase.desc())
                ).mappings()
            ]

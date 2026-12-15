"""Frozen recovery ledger schema introduced by migration 0006.

Payload columns contain authenticated ciphertext supplied by the recovery vault.
They deliberately have no dependency on a serializer or an encryption implementation.
"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_queries import query_runs

metadata = sa.MetaData()


def run_id():
    return sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(query_runs.c.query_id), primary_key=True
    )


def timestamp(name, *, nullable=False):
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=sa.func.clock_timestamp() if name == "created_at" else None,
    )


analysis_jobs = sa.Table(
    "analysis_jobs",
    metadata,
    run_id(),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("idem_sha256", sa.String(64), nullable=False),
    sa.Column("request_sha256", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("binding_sha256", sa.String(64), nullable=False),
    sa.Column("binding", JSONB, nullable=False),
    sa.Column("encrypted_body", sa.Text, nullable=False),
    sa.Column("limits", JSONB, nullable=False),
    sa.Column("data_version", sa.BigInteger, nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("code", sa.String(64), nullable=False, server_default="ok"),
    sa.Column("fence", sa.BigInteger, nullable=False, server_default="0"),
    sa.Column("attempt_id", UUID(as_uuid=True)),
    timestamp("lease_until", nullable=True),
    timestamp("deadline"),
    timestamp("created_at"),
    sa.Column("model_count", sa.Integer, nullable=False, server_default="0"),
    sa.Column("tool_count", sa.Integer, nullable=False, server_default="0"),
    sa.Column("reserved_micro", sa.BigInteger, nullable=False, server_default="0"),
    sa.Column("cost_micro", sa.BigInteger, nullable=False, server_default="0"),
    sa.Column("result_sha256", sa.String(64)),
    sa.UniqueConstraint("principal_id", "org_id", "idem_sha256", name="uq_job_owner_idem"),
    sa.CheckConstraint(
        "status IN ('ready','running','suspended','blocked','completed','failed','cancelled')",
        name="ck_analysis_job_status",
    ),
    sa.CheckConstraint(
        "fence>=0 AND data_version>=0 AND model_count>=0 AND tool_count>=0 "
        "AND reserved_micro>=0 AND cost_micro>=0",
        name="ck_analysis_job_counters",
    ),
    sa.CheckConstraint(
        "status<>'running' OR (attempt_id IS NOT NULL AND lease_until IS NOT NULL)",
        name="ck_analysis_job_lease",
    ),
    schema="platform",
)

analysis_attempts = sa.Table(
    "analysis_attempts",
    metadata,
    sa.Column("attempt_id", UUID(as_uuid=True), primary_key=True),
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), nullable=False
    ),
    sa.Column("fence", sa.BigInteger, nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    timestamp("started_at"),
    timestamp("finished_at", nullable=True),
    sa.UniqueConstraint("query_id", "fence", name="uq_analysis_attempt_fence"),
    sa.CheckConstraint(
        "status IN ('running','suspended','blocked','completed','failed','cancelled','abandoned')",
        name="ck_analysis_attempt_status",
    ),
    sa.CheckConstraint(
        "(status='running' AND finished_at IS NULL) OR "
        "(status<>'running' AND finished_at IS NOT NULL AND finished_at>=started_at)",
        name="ck_analysis_attempt_completion",
    ),
    schema="platform",
)

analysis_operations = sa.Table(
    "analysis_operations",
    metadata,
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), primary_key=True
    ),
    sa.Column("op_key", sa.String(128), primary_key=True),
    sa.Column("input_sha256", sa.String(64), nullable=False),
    sa.Column("kind", sa.String(16), nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("attempt_id", UUID(as_uuid=True), nullable=False),
    sa.Column("fence", sa.BigInteger, nullable=False),
    sa.Column("reservation_micro", sa.BigInteger, nullable=False),
    sa.Column("cost_micro", sa.BigInteger),
    sa.Column("encrypted_result", sa.Text),
    sa.Column(
        "model_call_id", UUID(as_uuid=True), sa.ForeignKey(model_calls.c.call_id), unique=True
    ),
    sa.Column("client_call_id", UUID(as_uuid=True)),
    sa.Column("server_call_id", UUID(as_uuid=True)),
    timestamp("created_at"),
    timestamp("finished_at", nullable=True),
    sa.CheckConstraint("kind IN ('model','tool')", name="ck_analysis_operation_kind"),
    sa.CheckConstraint(
        "status IN ('dispatching','succeeded','failed','uncertain')",
        name="ck_analysis_operation_status",
    ),
    sa.CheckConstraint(
        "reservation_micro>=0 AND (cost_micro IS NULL OR cost_micro>=0)",
        name="ck_analysis_operation_cost",
    ),
    sa.UniqueConstraint("query_id", "op_key", "model_call_id", name="uq_operation_model_binding"),
    schema="platform",
)

analysis_checkpoints = sa.Table(
    "analysis_checkpoints",
    metadata,
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), primary_key=True
    ),
    sa.Column("checkpoint_ns", sa.String(200), primary_key=True),
    sa.Column("checkpoint_id", sa.String(100), primary_key=True),
    sa.Column("parent_checkpoint_id", sa.String(100)),
    sa.Column("checkpoint_bundle", sa.Text, nullable=False),
    timestamp("created_at"),
    schema="platform",
)

analysis_pending_writes = sa.Table(
    "analysis_pending_writes",
    metadata,
    sa.Column("query_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("checkpoint_ns", sa.String(200), primary_key=True),
    sa.Column("checkpoint_id", sa.String(100), primary_key=True),
    sa.Column("task_id", sa.String(100), primary_key=True),
    sa.Column("write_index", sa.Integer, primary_key=True),
    sa.Column("writes_bundle", sa.Text, nullable=False),
    sa.ForeignKeyConstraint(
        ["query_id", "checkpoint_ns", "checkpoint_id"],
        [
            analysis_checkpoints.c.query_id,
            analysis_checkpoints.c.checkpoint_ns,
            analysis_checkpoints.c.checkpoint_id,
        ],
    ),
    schema="platform",
)

analysis_event_keys = sa.Table(
    "analysis_event_keys",
    metadata,
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), primary_key=True
    ),
    sa.Column("event_hash", sa.String(64), primary_key=True),
    schema="platform",
)

data_epoch = sa.Table(
    "data_epoch",
    metadata,
    sa.Column("singleton", sa.Integer, primary_key=True),
    sa.Column("version", sa.BigInteger, nullable=False),
    sa.CheckConstraint("singleton=1 AND version>=0", name="ck_data_epoch_singleton"),
    schema="platform",
)

analysis_model_receipts = sa.Table(
    "analysis_model_receipts",
    metadata,
    sa.Column(
        "model_call_id", UUID(as_uuid=True), sa.ForeignKey(model_calls.c.call_id), primary_key=True
    ),
    sa.Column("query_id", UUID(as_uuid=True), nullable=False),
    sa.Column("op_key", sa.String(128), nullable=False),
    sa.Column("encrypted_result", sa.Text, nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("actual_micro", sa.BigInteger),
    timestamp("created_at"),
    sa.ForeignKeyConstraint(
        ["query_id", "op_key", "model_call_id"],
        [
            analysis_operations.c.query_id,
            analysis_operations.c.op_key,
            analysis_operations.c.model_call_id,
        ],
    ),
    sa.CheckConstraint(
        "status IN ('succeeded','failed','uncertain')", name="ck_analysis_model_receipt_status"
    ),
    sa.CheckConstraint(
        "actual_micro IS NULL OR actual_micro>=0", name="ck_analysis_model_receipt_cost"
    ),
    schema="platform",
)

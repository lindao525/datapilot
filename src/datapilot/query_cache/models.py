"""Cache contracts are internal and never change the MCP business result."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

MAX_RESULT_BYTES = 65536
MAX_CACHE_ENTRIES = 128
CACHE_VERSION = "canonical-metrics-cache-v1"


class SourceFence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    data_epoch: Annotated[int, Field(ge=0)]
    dataset_id: Annotated[str, Field(min_length=1, max_length=100)]
    manifest_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    imported_at: Annotated[str, Field(min_length=1, max_length=100)]
    database_name: Annotated[str, Field(pattern=r"^datapilot(?:_test|_perf22)?$")]
    database_oid: Annotated[int, Field(gt=0)]
    postmaster_started_at: Annotated[str, Field(min_length=1, max_length=100)]
    scope_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

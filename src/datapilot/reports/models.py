"""Finite publication contracts. Rendering creates bytes; storage owns paths and I/O."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import Field, model_validator

from datapilot.charts.models import Hash, Source, StrictChart, UUIDText

LEGACY_VERSION = "datapilot-report-1.0.0"
VERSION = "datapilot-report-1.1.0"
SUPPORTED_VERSIONS = frozenset({LEGACY_VERSION, VERSION})
MAX_FILES = 68
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
FILE_LIMITS = {
    "html": 8 * 1024 * 1024,
    "csv": 8 * 1024 * 1024,
    "evidence": 4 * 1024 * 1024,
    "charts": 1024 * 1024,
    "svg": 1024 * 1024,
}
MEDIA_TYPES = {
    "html": "text/html; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "evidence": "application/json",
    "charts": "application/json",
    "svg": "image/svg+xml",
}
Kind = Literal["html", "csv", "evidence", "charts", "svg"]
Storage = Literal["reports", "charts"]
FileID = Annotated[str, Field(pattern=r"^(?:html|csv|evidence|charts|svg-[0-9a-f]{64})$")]
Version = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,79}$")]
CSV_POLICY = {
    "encoding": "UTF-8 BOM",
    "quoting": "QUOTE_ALL; CRLF records",
    "text": "prefix single apostrophe; control and bidi characters shown as \\uXXXX",
    "exact_value": "validated ASCII decimal; unchanged; empty means unavailable",
    "exact_text": "single-apostrophe text representation of exact_value",
    "original_text": "preserved in evidence.json canonical_result",
    "spreadsheet_limit": (
        "CSV bytes retain exact decimals; spreadsheet auto-import may round after 15 digits. "
        "Import exact_text as text. Prefixing is not a universal save/reopen formula defense."
    ),
}


def canonical_bytes(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


@dataclass(frozen=True)
class RenderedFile:
    file_id: str
    kind: str
    storage: str
    name: str
    content: bytes
    media_type: str
    label: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()

    @property
    def size(self) -> int:
        return len(self.content)


@dataclass(frozen=True)
class RenderedReport:
    report_id: str
    query_id: str
    scope_sha256: str
    result_sha256: str
    chart_sha256: str
    report_version: str
    chart_version: str
    created_at: str
    source: dict
    files: tuple[RenderedFile, ...]
    numeric_index: tuple[dict, ...]


class FileDescriptor(StrictChart):
    file_id: FileID
    kind: Kind
    storage: Storage
    name: Annotated[str, Field(min_length=1, max_length=80)]
    relative_path: Annotated[str, Field(min_length=1, max_length=240)]
    sha256: Hash
    size: Annotated[int, Field(strict=True, gt=0, le=8 * 1024 * 1024)]
    media_type: Annotated[str, Field(min_length=1, max_length=80)]

    @model_validator(mode="after")
    def finite_file(self):
        expected_name = {
            "html": "report.html",
            "csv": "data.csv",
            "evidence": "evidence.json",
            "charts": "charts.json",
            "svg": f"chart-{self.file_id.removeprefix('svg-')}.svg",
        }[self.kind]
        if (
            self.name != expected_name
            or self.file_id != ("svg-" + self.name[6:-4] if self.kind == "svg" else self.kind)
            or self.storage != ("charts" if self.kind in {"svg", "charts"} else "reports")
            or self.media_type != MEDIA_TYPES[self.kind]
            or self.size > FILE_LIMITS[self.kind]
            or not re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/"
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/[a-z0-9.-]+",
                self.relative_path,
            )
            or any(part in {"", ".", ".."} for part in self.relative_path.split("/"))
            or self.relative_path.split("/")[-1] != self.name
        ):
            raise ValueError("invalid report file descriptor")
        return self


class PublicationManifest(StrictChart):
    report_id: UUIDText
    attempt_id: UUIDText
    publication_fence: Annotated[int, Field(strict=True, ge=1)]
    query_id: UUIDText
    scope_sha256: Hash
    result_sha256: Hash
    chart_sha256: Hash
    report_version: Literal["datapilot-report-1.0.0", "datapilot-report-1.1.0"]
    chart_version: Literal["datapilot-charts-1.0.0"]
    created_at: Annotated[str, Field(min_length=20, max_length=40)]
    source: Source
    files: Annotated[list[FileDescriptor], Field(min_length=4, max_length=MAX_FILES)]
    csv_policy: dict[str, str] = CSV_POLICY

    @model_validator(mode="after")
    def finite_manifest(self):
        created = datetime.fromisoformat(self.created_at)
        if created.tzinfo is None or created.utcoffset() != UTC.utcoffset(created):
            raise ValueError("publication time must have an explicit UTC offset")
        identifiers = [item.file_id for item in self.files]
        if (
            len(identifiers) != len(set(identifiers))
            or not {"html", "csv", "evidence", "charts"} <= set(identifiers)
            or len({(f.storage, f.relative_path) for f in self.files}) != len(self.files)
            or sum(item.size for item in self.files) > MAX_TOTAL_BYTES
            or self.csv_policy != CSV_POLICY
            or any(
                item.relative_path != f"{self.report_id}/{self.attempt_id}/{item.name}"
                for item in self.files
            )
        ):
            raise ValueError("invalid publication manifest")
        if len(canonical_bytes(self.model_dump(mode="json"))) > MAX_MANIFEST_BYTES:
            raise ValueError("publication manifest byte limit")
        return self


def manifest_bytes(manifest: PublicationManifest | dict) -> bytes:
    """Return exactly the bytes hashed by the publication index, never a recursive entry."""
    parsed = PublicationManifest.model_validate(manifest)
    return canonical_bytes(parsed.model_dump(mode="json"))

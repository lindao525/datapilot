"""Deterministic UTF-8 JSONL bundles, integrity checks and non-overwriting publication."""

import hashlib
import json
import platform
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import Field

from datapilot.datasets.generate import GENERATOR_VERSION, SCHEMA_VERSION, generate_dataset
from datapilot.datasets.models import TABLE_MODELS, Dataset, Row
from datapilot.datasets.reference import GOLDEN_CASES, reference_report
from datapilot.datasets.validate import validate_dataset


class FileRecord(Row):
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    bytes: int = Field(ge=0)
    rows: int | None = Field(default=None, ge=0)


class Manifest(Row):
    schema_version: Literal["retail-v1"]
    generator_version: Literal["1"]
    dataset_id: str
    seed: int = Field(ge=0, le=2**32 - 1)
    background_orders: int = Field(ge=0, le=100000)
    python_version: str
    dependencies: dict[str, str]
    simulated_data: Literal[True] = True
    business_timezone: Literal["Asia/Shanghai"] = "Asia/Shanghai"
    currency: Literal["CNY"] = "CNY"
    files: dict[str, FileRecord]


def canonical_json(value) -> bytes:
    return (
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        + "\n"
    ).encode("utf-8")


def table_bytes(rows: list) -> bytes:
    return b"".join(canonical_json(row.model_dump(mode="json")) for row in rows)


def payloads(dataset: Dataset) -> dict[str, bytes]:
    return {f"{name}.jsonl": table_bytes(rows) for name, rows in dataset.tables.items()} | {
        "reference_report.json": canonical_json(reference_report(dataset)),
        "reference_expectations.json": canonical_json(GOLDEN_CASES),
        "schema.json": canonical_json(
            {name: model.model_json_schema() for name, model in TABLE_MODELS.items()}
        ),
    }


def load_bundle(directory: Path) -> tuple[Dataset, Manifest]:
    if (directory / "manifest.json").is_symlink():
        raise ValueError("manifest must be a regular bundle file")
    manifest = Manifest.model_validate_json((directory / "manifest.json").read_bytes())
    expected_files = {f"{name}.jsonl" for name in TABLE_MODELS} | {
        "reference_report.json",
        "reference_expectations.json",
        "schema.json",
    }
    if set(manifest.files) != expected_files:
        raise ValueError("unexpected manifest file list")
    if manifest.dataset_id != f"{SCHEMA_VERSION}-s{manifest.seed}-n{manifest.background_orders}":
        raise ValueError("manifest identity does not match generation parameters")
    dataset = Dataset()
    for filename, file_record in manifest.files.items():
        path = directory / filename
        if path.is_symlink() or path.resolve().parent != directory.resolve():
            raise ValueError("bundle file points outside its directory")
        content = path.read_bytes()
        if (
            len(content) != file_record.bytes
            or hashlib.sha256(content).hexdigest() != file_record.sha256
        ):
            raise ValueError(f"bundle integrity check failed: {filename}")
        if filename.endswith(".jsonl"):
            table = filename.removesuffix(".jsonl")
            dataset.tables[table] = [
                TABLE_MODELS[table].model_validate_json(line) for line in content.splitlines()
            ]
            if len(dataset.tables[table]) != file_record.rows:
                raise ValueError(f"bundle row count mismatch: {filename}")
    validate_dataset(dataset)
    if json.loads((directory / "reference_report.json").read_bytes()) != reference_report(dataset):
        raise ValueError("stored reference report does not match facts")
    if json.loads((directory / "reference_expectations.json").read_bytes()) != GOLDEN_CASES:
        raise ValueError("handwritten expectations differ from the generator version")
    if len(dataset.tables["orders"]) != manifest.background_orders + 9:
        raise ValueError("manifest order count mismatch")
    return dataset, manifest


def publish_bundle(
    root: Path, seed: int = 20261023, background_orders: int = 1000
) -> tuple[Path, Manifest]:
    if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
        raise ValueError("seed must be between 0 and 2**32-1")
    dataset = generate_dataset(seed, background_orders)
    validate_dataset(dataset)
    files = payloads(dataset)
    identifier = f"{SCHEMA_VERSION}-s{seed}-n{background_orders}"
    if not root.is_absolute():
        raise ValueError("dataset root must be absolute")
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = root / identifier
    if target.resolve().parent != root:
        raise ValueError("dataset target escapes root")
    manifest = Manifest(
        schema_version=SCHEMA_VERSION,
        generator_version=GENERATOR_VERSION,
        dataset_id=identifier,
        seed=seed,
        background_orders=background_orders,
        python_version=platform.python_version(),
        dependencies={name: version(name) for name in ("pydantic", "tzdata")},
        files={
            name: FileRecord(
                sha256=hashlib.sha256(content).hexdigest(),
                bytes=len(content),
                rows=len(dataset.tables[name.removesuffix(".jsonl")])
                if name.endswith(".jsonl")
                else None,
            )
            for name, content in files.items()
        },
    )
    if target.exists():
        _, existing = load_bundle(target)
        if existing != manifest:
            raise FileExistsError("existing dataset differs; refusing to overwrite")
        return target, existing
    # The only recursive cleanup belongs to this newly created, root-contained wrapper.
    with TemporaryDirectory(prefix=f".{identifier}-", dir=root) as staging:
        staging_path = Path(staging).resolve()
        if staging_path.parent != root:
            raise ValueError("staging directory escapes dataset root")
        payload_dir = staging_path / "payload"
        payload_dir.mkdir()
        for name, content in files.items():
            (payload_dir / name).write_bytes(content)
        (payload_dir / "manifest.json").write_bytes(
            canonical_json(manifest.model_dump(mode="json"))
        )
        load_bundle(payload_dir)
        # Both source and target have been checked to remain within this data root.
        if not payload_dir.resolve().is_relative_to(root) or target.resolve().parent != root:
            raise ValueError("publication path changed outside dataset root")
        payload_dir.rename(target)
    return target, manifest

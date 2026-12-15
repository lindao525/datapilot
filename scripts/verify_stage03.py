"""Verify the real dataset CLI, non-overwriting reuse and reference reconciliation."""

import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import reference_report
from datapilot.datasets.validate import validate_dataset
from datapilot.storage import initialize_storage

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run_cli(*arguments: str, expected_exit: int = 0) -> dict | None:
    result = subprocess.run(
        [sys.executable, "-m", "datapilot.datasets.cli", *arguments],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    if result.returncode != expected_exit:
        raise AssertionError(f"Dataset CLI returned unexpected status: {result.returncode}")
    return json.loads(result.stdout) if expected_exit == 0 else None


def file_state(directory: Path) -> dict:
    return {
        path.name: {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "modified_ns": path.stat().st_mtime_ns,
        }
        for path in directory.iterdir()
        if path.is_file()
    }


def main() -> None:
    if Path.cwd().resolve() != PROJECT_ROOT:
        raise SystemExit("Run from the DataPilot project root")
    paths = initialize_storage(Settings().data_dir)
    generated = run_cli("generate", "--seed", "20261023", "--orders", "1000")
    directory = Path(generated["directory"])
    if directory.resolve().parent != paths["datasets"]:
        raise AssertionError("Dataset escaped configured storage")
    before = file_state(directory)
    reused = run_cli("generate", "--seed", "20261023", "--orders", "1000")
    verified = run_cli("verify", "--dataset", generated["dataset_id"])
    if before != file_state(directory) or generated != reused or generated != verified:
        raise AssertionError("Repeated generation changed an existing dataset")
    run_cli("verify", "--dataset", "../outside", expected_exit=2)
    run_cli("generate", "--orders", "-1", expected_exit=2)
    dataset, manifest = load_bundle(directory)
    report = reference_report(dataset)
    total_delta = report["september_vs_august"]["delta_cents"]
    if sum(row["delta_cents"] for row in report["channel_contributions"].values()) != total_delta:
        raise AssertionError("Contribution deltas do not reconcile")
    record = {
        "checked_at_utc": datetime.now(UTC).isoformat(),
        "result": "passed",
        "dataset_id": manifest.dataset_id,
        "resolved_directory": str(directory.resolve()),
        "row_counts": validate_dataset(dataset),
        "total_rows": sum(map(len, dataset.tables.values())),
        "file_count": len(before),
        "total_bytes": sum(path.stat().st_size for path in directory.iterdir()),
        "manifest_sha256": before["manifest.json"]["sha256"],
        "identical_regeneration_preserved_bytes_and_mtimes": True,
        "cli_verify_passed": True,
        "invalid_identifier_exit": 2,
        "invalid_size_exit": 2,
        "handwritten_case_count": len(report["cases"]),
        "reference_results": report,
        "postgresql_connected": False,
        "model_called": False,
        "scope_note": "Python reference verified; PostgreSQL import and queries are next course",
    }
    output = paths["verification"] / "03-dataset-verification.json"
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Stage 03 dataset verification passed: {output}")


if __name__ == "__main__":
    main()

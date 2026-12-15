"""Project-owned storage initialization and read/write probes."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile

STORAGE_NAMES = (
    "postgres",
    "redis",
    "datasets",
    "reports",
    "charts",
    "logs",
    "backups",
    "verification",
)


def probe_directory(directory: Path) -> None:
    """Verify an actual write and read; remove only the exact probe file we created."""
    probe_path: Path | None = None
    try:
        with NamedTemporaryFile(prefix=".datapilot-probe-", dir=directory, delete=False) as probe:
            probe_path = Path(probe.name)
            probe.write(b"datapilot-storage-probe")
        if probe_path.read_bytes() != b"datapilot-storage-probe":
            raise OSError("Storage read/write probe failed")
    finally:
        if probe_path is not None:
            probe_path.unlink(missing_ok=True)


def initialize_storage(root: Path) -> dict[str, Path]:
    """Keep initialized paths inside the resolved, configured root."""
    root = root.resolve()
    if not root.is_absolute() or (os.name == "nt" and root.drive.upper() != "D:"):
        raise OSError("Storage root must resolve to an approved absolute path")
    root.mkdir(parents=True, exist_ok=True)
    probe_directory(root)
    paths: dict[str, Path] = {}
    for name in STORAGE_NAMES:
        candidate = root / name
        if not candidate.resolve().is_relative_to(root):
            raise OSError("Storage subdirectory resolves outside configured root")
        candidate.mkdir(exist_ok=True)
        probe_directory(candidate)
        paths[name] = candidate.resolve()
    return paths

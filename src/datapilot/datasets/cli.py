"""Generate or verify a project-owned synthetic dataset from the project root."""

import argparse
import json
import re
import sys

from pydantic import ValidationError

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle, publish_bundle
from datapilot.datasets.reference import reference_report
from datapilot.datasets.validate import validate_dataset
from datapilot.storage import initialize_storage


def main() -> None:
    parser = argparse.ArgumentParser(description="DataPilot simulated retail dataset")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser(
        "generate", help="Generate or verify an identical existing bundle"
    )
    generate.add_argument("--seed", type=int, default=20261023)
    generate.add_argument(
        "--orders", type=int, default=1000, help="Background orders, plus 9 fixed reference orders"
    )
    verify = commands.add_parser(
        "verify", help="Verify checksums, row contracts and business invariants"
    )
    verify.add_argument("--dataset", required=True)
    args = parser.parse_args()
    try:
        settings = Settings()
        root = initialize_storage(settings.data_dir)["datasets"]
        if args.command == "generate":
            directory, manifest = publish_bundle(root, args.seed, args.orders)
        else:
            if not re.fullmatch(r"retail-v1-s[0-9]{1,10}-n[0-9]{1,6}", args.dataset):
                raise ValueError("invalid dataset identifier")
            directory = root / args.dataset
            if directory.resolve().parent != root:
                raise ValueError("dataset directory escapes configured root")
            _, manifest = load_bundle(directory)
        dataset, _ = load_bundle(directory)
        output = {
            "status": "verified",
            "dataset_id": manifest.dataset_id,
            "directory": str(directory),
            "row_counts": validate_dataset(dataset),
            "reference": reference_report(dataset)["september_vs_august"],
            "postgresql_connected": False,
        }
    except (OSError, ValueError, ValidationError):
        # Dataset input may be untrusted; avoid echoing content or local secrets.
        print(
            "Dataset operation failed: check configuration, parameters, integrity and invariants",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

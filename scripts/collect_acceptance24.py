"""Collect final evidence from files only. Does not start any service or test."""

import argparse
import json
from pathlib import Path

from datapilot.acceptance.manifest import collect, markdown_summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--run-directory", default="data/evaluations/24-final-20261031")
    parser.add_argument("--adopted", default="data/verification/24-adopted-evidence.json")
    parser.add_argument(
        "--partial-report",
        default="data/acceptance24/partial-report/verification/partial-report24.json",
        help="Explicit original or same-query follow-up evidence; no automatic newest selection",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    output = root / "data/verification/24-acceptance.json"
    summary = root / "docs/验收矩阵.md"
    if output.exists():
        raise SystemExit(
            "final acceptance output exists; preserve it and review before another collection"
        )
    manifest = collect(root, args.run_directory, args.adopted, args.partial_report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary.write_text(markdown_summary(manifest), encoding="utf-8")
    print(json.dumps({"status": manifest["status"], "output": str(output)}, ensure_ascii=False))
    return 0 if manifest["status"] == "passed" else 2


if __name__ == "__main__":
    raise SystemExit(main())

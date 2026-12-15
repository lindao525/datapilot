"""Owner migrations and validated dataset import using separate role credentials."""

import argparse
import json
import sys

from datapilot.config import Settings
from datapilot.persistence.importer import import_bundle
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.migrate import migrate
from datapilot.persistence.statistics import analyze_retail
from datapilot.storage import initialize_storage


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("upgrade")
    commands.add_parser("analyze")
    loader = commands.add_parser("import")
    loader.add_argument("--dataset", required=True)
    args = parser.parse_args()
    try:
        settings = Settings()
        if args.command == "upgrade":
            migrate(settings)
            result = {"status": "upgraded", "target": "head"}
        elif args.command == "analyze":
            engine = engine_for(local_url(settings, "owner"))
            try:
                result = analyze_retail(engine)
            finally:
                engine.dispose()
        else:
            import re

            if not re.fullmatch(r"retail-v1-s[0-9]{1,10}-n[0-9]{1,6}", args.dataset):
                raise ValueError("invalid dataset identifier")
            root = initialize_storage(settings.data_dir)["datasets"]
            directory = root / args.dataset
            if directory.resolve().parent != root:
                raise ValueError("dataset escapes root")
            engine = engine_for(local_url(settings, "ingest"))
            try:
                result = import_bundle(engine, directory)
            finally:
                engine.dispose()
    except Exception:
        print(
            "Database operation failed; check target, migration, permissions and dataset integrity",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

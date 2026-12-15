"""Prepare local secrets, then provision roles; never prints passwords or DSNs."""

import argparse
import json
from pathlib import Path

from sqlalchemy import text

from datapilot.config import Settings
from datapilot.persistence.local import ROLES, credentials, engine_for, local_url, prepare_local

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def provision_roles() -> None:
    settings = Settings()
    value = credentials(settings)
    engine = engine_for(local_url(settings, "admin"))
    try:
        with engine.begin() as connection:
            for key, name in ROLES.items():
                if key == "admin":
                    continue
                connection.execute(
                    text(
                        "SELECT set_config('datapilot.bootstrap_role', :role, true), "
                        "set_config('datapilot.bootstrap_password', :password, true)"
                    ),
                    {"role": name, "password": value["passwords"][key]},
                )
                connection.execute(
                    text("""
                    DO $role$ DECLARE r text := current_setting('datapilot.bootstrap_role'); BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
                      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB '
                        || 'NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
                    END IF;
                    EXECUTE format('ALTER ROLE %I PASSWORD %L', r,
                      current_setting('datapilot.bootstrap_password'));
                    END $role$;
                """)
                )
            connection.execute(text("ALTER DATABASE datapilot OWNER TO datapilot_owner"))
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            if not connection.scalar(
                text("SELECT 1 FROM pg_database WHERE datname='datapilot_test'")
            ):
                connection.execute(text("CREATE DATABASE datapilot_test OWNER datapilot_owner"))
        for database in ("datapilot", "datapilot_test"):
            db_engine = engine_for(local_url(settings, "admin", database))
            try:
                with db_engine.begin() as connection:
                    connection.execute(text(f"REVOKE ALL ON DATABASE {database} FROM PUBLIC"))
                    connection.execute(
                        text(
                            f"GRANT CONNECT ON DATABASE {database} "
                            "TO datapilot_owner, datapilot_ingest, datapilot_reader, datapilot_app"
                        )
                    )
                    connection.execute(text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
                    for schema in ("retail", "platform"):
                        connection.execute(
                            text(
                                f"CREATE SCHEMA IF NOT EXISTS {schema} "
                                "AUTHORIZATION datapilot_owner"
                            )
                        )
                    connection.execute(
                        text("ALTER ROLE datapilot_reader SET default_transaction_read_only = on")
                    )
                    connection.execute(
                        text("ALTER ROLE datapilot_reader SET statement_timeout = '3s'")
                    )
                    connection.execute(text("ALTER ROLE datapilot_reader SET lock_timeout = '1s'"))
            finally:
                db_engine.dispose()
    finally:
        engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("prepare", "roles"))
    args = parser.parse_args()
    if Path.cwd().resolve() != PROJECT_ROOT:
        raise SystemExit("Run from the DataPilot root")
    try:
        result = prepare_local(PROJECT_ROOT) if args.command == "prepare" else provision_roles()
    except Exception:
        raise SystemExit(
            "Database setup failed; check project configuration and private local secrets"
        ) from None
    print(json.dumps({"status": "completed", "operation": args.command, "details": result}))


if __name__ == "__main__":
    main()

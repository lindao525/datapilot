"""Run project migrations on an explicit allowed database using the owner role."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text

from datapilot.persistence.local import engine_for, local_url


def prepare_rls_view_role(connection):
    """Admin-only preparation for an isolated, unassumable analysis view owner.

    The migration owner may assume this role to alter the view. Application,
    reader and ingest credentials must never be members, directly or indirectly.
    """
    connection.execute(
        text("""
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='datapilot_rls_view') THEN
            CREATE ROLE datapilot_rls_view NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
              NOREPLICATION NOBYPASSRLS NOINHERIT;
          END IF;
        END $$
    """)
    )
    connection.execute(
        text(
            "ALTER ROLE datapilot_rls_view NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS NOINHERIT"
        )
    )
    # Harden existing service roles too: CREATE ROLE IF MISSING alone is insufficient.
    for role in ("datapilot_reader", "datapilot_app", "datapilot_ingest"):
        connection.execute(
            text(f"ALTER ROLE {role} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
        )
        if connection.scalar(
            text(
                "SELECT pg_has_role(:role,'datapilot_rls_view','MEMBER') "
                "OR pg_has_role(:role,'datapilot_owner','MEMBER') "
                "OR pg_has_role(:role,'datapilot_admin','MEMBER') "
                "OR EXISTS (SELECT 1 FROM pg_roles inherited "
                "WHERE inherited.rolname<>:role "
                "AND pg_has_role(:role,inherited.oid,'MEMBER') "
                "AND (inherited.rolsuper OR inherited.rolbypassrls "
                "OR inherited.rolcreaterole OR inherited.rolname='datapilot_ingest' "
                "OR EXISTS (SELECT 1 FROM pg_class c "
                "JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname='retail' AND c.relkind IN ('r','p') "
                "AND c.relowner=inherited.oid)))"
            ),
            {"role": role},
        ):
            raise RuntimeError("Service role has an unsafe maintenance role membership")
    if connection.scalar(
        text("""
        SELECT EXISTS (SELECT 1 FROM pg_auth_members m
          JOIN pg_roles r ON r.oid=m.member
          JOIN pg_roles parent ON parent.oid=m.roleid
          WHERE (r.rolname='datapilot_rls_view')
             OR (parent.rolname='datapilot_rls_view' AND r.rolname<>'datapilot_owner'))
    """)
    ):
        raise RuntimeError("The isolated RLS view role has unexpected memberships")
    if connection.scalar(
        text("""
        SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          JOIN pg_roles r ON r.oid=c.relowner
          WHERE n.nspname='retail' AND c.relkind IN ('r','p')
            AND r.rolname='datapilot_rls_view')
    """)
    ):
        raise RuntimeError("RLS view role must not own business tables")
    connection.execute(text("GRANT datapilot_rls_view TO datapilot_owner"))
    connection.execute(text("GRANT CREATE ON SCHEMA retail TO datapilot_rls_view"))


def migrate(settings, database="datapilot"):
    project_root = Path(__file__).resolve().parents[3]
    config = Config(str(project_root / "alembic.ini"))
    admin = engine_for(local_url(settings, "admin", database))
    engine = engine_for(local_url(settings, "owner", database))
    prepared = False
    try:
        with admin.begin() as connection:
            prepare_rls_view_role(connection)
        prepared = True
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
        try:
            if prepared:
                with admin.begin() as connection:
                    connection.execute(
                        text("REVOKE CREATE ON SCHEMA retail FROM datapilot_rls_view")
                    )
        finally:
            admin.dispose()

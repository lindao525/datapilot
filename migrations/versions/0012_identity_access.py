"""Private users, live memberships, opaque sessions and reader delegation resolver."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_identity import metadata

revision = "0012_identity_access"
down_revision = "0011_report_artifacts"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Identity migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    updates = {
        "identity_users": "password_hash,active,auth_epoch",
        "identity_organizations": "name,active",
        "identity_memberships": "role,scope,scope_sha256,active",
        "identity_sessions": "revoked_at",
        "identity_delegations": "revoked_at",
        "identity_login_attempts": "window_start,failures,blocked_until",
    }
    for table, columns in updates.items():
        op.execute(
            f"REVOKE ALL ON platform.{table} "
            "FROM PUBLIC, datapilot_reader, datapilot_ingest, datapilot_app"
        )
        op.execute(f"GRANT SELECT, INSERT ON platform.{table} TO datapilot_app")
        op.execute(f"GRANT UPDATE ({columns}) ON platform.{table} TO datapilot_app")
    op.execute("""
        CREATE FUNCTION platform.protect_identity_user() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $$
        BEGIN
          IF ROW(NEW.user_id,NEW.username,NEW.created_at)
             IS DISTINCT FROM ROW(OLD.user_id,OLD.username,OLD.created_at) THEN
            RAISE EXCEPTION 'Identity is immutable' USING ERRCODE='23514';
          END IF;
          IF NEW.password_hash IS DISTINCT FROM OLD.password_hash
             OR NEW.active IS DISTINCT FROM OLD.active THEN
            NEW.auth_epoch := OLD.auth_epoch + 1;
          ELSIF NEW.auth_epoch < OLD.auth_epoch THEN
            RAISE EXCEPTION 'Identity epoch cannot decrease' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER protect_identity_user BEFORE UPDATE ON platform.identity_users
        FOR EACH ROW EXECUTE FUNCTION platform.protect_identity_user();
        REVOKE ALL ON FUNCTION platform.protect_identity_user() FROM PUBLIC;
    """)
    op.execute("""
        CREATE FUNCTION platform.protect_identity_membership() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $$
        BEGIN
          IF ROW(NEW.user_id,NEW.org_id,NEW.principal_id)
             IS DISTINCT FROM ROW(OLD.user_id,OLD.org_id,OLD.principal_id) THEN
            RAISE EXCEPTION 'Membership identity is immutable' USING ERRCODE='23514';
          END IF;
          NEW.revision := OLD.revision + 1;
          RETURN NEW;
        END $$;
        CREATE TRIGGER protect_identity_membership BEFORE UPDATE ON platform.identity_memberships
        FOR EACH ROW EXECUTE FUNCTION platform.protect_identity_membership();
        REVOKE ALL ON FUNCTION platform.protect_identity_membership() FROM PUBLIC;
    """)
    # A removed membership/organization cannot revive an old session after reactivation.
    # Trigger uses the owner because the app deliberately cannot update credential identity.
    op.execute("""
        CREATE FUNCTION platform.revoke_identity_membership_sessions() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN
          IF NOT NEW.active THEN
            UPDATE platform.identity_sessions SET revoked_at=pg_catalog.clock_timestamp()
            WHERE user_id=NEW.user_id AND org_id=NEW.org_id AND revoked_at IS NULL;
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER revoke_identity_membership_sessions
        AFTER UPDATE ON platform.identity_memberships
        FOR EACH ROW EXECUTE FUNCTION platform.revoke_identity_membership_sessions();
        REVOKE ALL ON FUNCTION platform.revoke_identity_membership_sessions() FROM PUBLIC;
        CREATE FUNCTION platform.revoke_identity_organization_sessions() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        BEGIN
          IF NOT NEW.active THEN
            UPDATE platform.identity_sessions SET revoked_at=pg_catalog.clock_timestamp()
            WHERE org_id=NEW.org_id AND revoked_at IS NULL;
            UPDATE platform.identity_delegations SET revoked_at=pg_catalog.clock_timestamp()
            WHERE org_id=NEW.org_id AND revoked_at IS NULL;
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER revoke_identity_organization_sessions
        AFTER UPDATE ON platform.identity_organizations
        FOR EACH ROW EXECUTE FUNCTION platform.revoke_identity_organization_sessions();
        REVOKE ALL ON FUNCTION platform.revoke_identity_organization_sessions() FROM PUBLIC;
    """)
    op.execute("""
        CREATE FUNCTION platform.resolve_identity_delegation(token text) RETURNS jsonb
        LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog
        AS $$
          SELECT pg_catalog.jsonb_build_object(
            'scope',m.scope,'scope_sha256',m.scope_sha256,'role',m.role)
          FROM platform.identity_delegations d
          JOIN platform.identity_users u ON u.user_id=d.user_id
          JOIN platform.identity_organizations o ON o.org_id=d.org_id
          JOIN platform.identity_memberships m ON m.user_id=d.user_id AND m.org_id=d.org_id
          WHERE pg_catalog.length(token)=43 AND token ~ '^[A-Za-z0-9_-]{43}$'
            AND d.token_sha256=pg_catalog.encode(
                pg_catalog.sha256(pg_catalog.convert_to(token,'UTF8')),'hex')
            AND d.revoked_at IS NULL AND d.expires_at > pg_catalog.clock_timestamp()
            AND u.active AND o.active AND m.active
            AND u.auth_epoch=d.user_epoch AND m.revision=d.member_revision
            AND m.scope_sha256=d.scope_sha256 AND m.role IN ('viewer','analyst','org_admin')
        $$;
        REVOKE ALL ON FUNCTION platform.resolve_identity_delegation(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION platform.resolve_identity_delegation(text)
        TO datapilot_reader, datapilot_app;
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of identity and revocation history")

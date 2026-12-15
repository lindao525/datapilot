"""Lock before writes, enqueue after writes; immediate mode must check new facts."""

from alembic import op

revision = "0002_trigger_timing"
down_revision = "0001_retail"
branch_labels = None
depends_on = None

DDL = """
CREATE OR REPLACE FUNCTION retail._queue_order_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, retail AS $$
DECLARE old_row jsonb; new_row jsonb; k record;
BEGIN
  IF TG_OP<>'INSERT' THEN old_row=to_jsonb(OLD); END IF;
  IF TG_OP<>'DELETE' THEN new_row=to_jsonb(NEW); END IF;
  FOR k IN SELECT DISTINCT v->>'org_id' AS org_id, COALESCE(v->>'order_id',v->>'id') AS order_id
           FROM (VALUES (old_row),(new_row)) rows(v) WHERE v IS NOT NULL ORDER BY 1,2 LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended(k.org_id || '/' || k.order_id,0));
  END LOOP;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION retail._enqueue_order_v2() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, retail AS $$
DECLARE old_row jsonb; new_row jsonb; k record;
BEGIN
  IF TG_OP<>'INSERT' THEN old_row=to_jsonb(OLD); END IF;
  IF TG_OP<>'DELETE' THEN new_row=to_jsonb(NEW); END IF;
  FOR k IN SELECT DISTINCT v->>'org_id' AS org_id, COALESCE(v->>'order_id',v->>'id') AS order_id
           FROM (VALUES (old_row),(new_row)) rows(v) WHERE v IS NOT NULL ORDER BY 1,2 LOOP
    INSERT INTO retail._pending_checks VALUES (txid_current(),k.org_id,k.order_id)
      ON CONFLICT DO NOTHING;
  END LOOP;
  RETURN NULL;
END $$;

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['orders','order_items','payments','payment_allocations','refunds'] LOOP
    EXECUTE format('DROP TRIGGER queue_order_check ON retail.%I',t);
    EXECUTE format('CREATE TRIGGER lock_order_write BEFORE INSERT OR UPDATE OR DELETE '
      || 'ON retail.%I FOR EACH ROW EXECUTE FUNCTION retail._queue_order_v1()',t);
    EXECUTE format('CREATE TRIGGER enqueue_order_check AFTER INSERT OR UPDATE OR DELETE '
      || 'ON retail.%I FOR EACH ROW EXECUTE FUNCTION retail._enqueue_order_v2()',t);
  END LOOP;
END $$;
REVOKE ALL ON FUNCTION retail._enqueue_order_v2() FROM PUBLIC;
"""


def upgrade():
    op.get_bind().exec_driver_sql(DDL, execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Refusing downgrade to an integrity timing vulnerability")

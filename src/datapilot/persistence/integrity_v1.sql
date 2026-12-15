-- Frozen migration 0001: deferred checks run once per dirty order, not once per item.
CREATE FUNCTION retail._check_order_v1(p_org text, p_order text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, retail AS $$
DECLARE o retail.orders%ROWTYPE; captured bigint;
BEGIN
  SELECT * INTO o FROM retail.orders WHERE org_id=p_org AND id=p_order;
  IF NOT FOUND THEN RETURN; END IF;
  IF (SELECT COALESCE(sum(payable_cents),0) FROM retail.order_items WHERE org_id=p_org AND order_id=p_order) <> o.item_total_cents THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_order_item_total_mismatch';
  END IF;
  IF EXISTS (SELECT 1 FROM retail.payments WHERE org_id=p_org AND order_id=p_order AND attempted_at<o.placed_at) THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_payment_precedes_order';
  END IF;
  IF EXISTS (
    SELECT p.id FROM retail.payments p LEFT JOIN retail.payment_allocations a ON a.org_id=p.org_id AND a.payment_id=p.id
    WHERE p.org_id=p_org AND p.order_id=p_order GROUP BY p.id,p.status,p.amount_cents
    HAVING COALESCE(sum(a.amount_cents),0) <> CASE WHEN p.status='succeeded' THEN p.amount_cents ELSE 0 END
  ) THEN RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_payment_allocation_mismatch'; END IF;
  IF EXISTS (
    SELECT i.id FROM retail.order_items i LEFT JOIN retail.payment_allocations a ON a.org_id=i.org_id AND a.order_item_id=i.id
    WHERE i.org_id=p_org AND i.order_id=p_order GROUP BY i.id,i.payable_cents
    HAVING COALESCE(sum(a.amount_cents),0)>i.payable_cents
  ) THEN RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_item_overcapture'; END IF;
  SELECT COALESCE(sum(amount_cents),0) INTO captured FROM retail.payment_allocations WHERE org_id=p_org AND order_id=p_order;
  IF (o.status='paid' AND captured<>o.item_total_cents)
     OR (o.status='partially_paid' AND NOT (captured>0 AND captured<o.item_total_cents))
     OR (o.status IN ('pending_payment','cancelled') AND captured<>0) THEN
    RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_order_capture_state_mismatch';
  END IF;
  IF EXISTS (
    SELECT 1 FROM retail.refunds r JOIN retail.payments p ON p.org_id=r.org_id AND p.id=r.payment_id
    WHERE r.org_id=p_org AND r.order_id=p_order AND (p.succeeded_at IS NULL OR r.attempted_at<p.succeeded_at)
  ) THEN RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_refund_precedes_capture'; END IF;
  IF EXISTS (
    SELECT a.id FROM retail.payment_allocations a JOIN retail.refunds r
    ON r.org_id=a.org_id AND r.payment_id=a.payment_id AND r.order_item_id=a.order_item_id
    WHERE a.org_id=p_org AND a.order_id=p_order GROUP BY a.id,a.amount_cents
    HAVING COALESCE(sum(r.amount_cents) FILTER (WHERE r.status='succeeded'),0)>a.amount_cents
  ) THEN RAISE EXCEPTION USING ERRCODE='23514', MESSAGE='retail_refund_exceeds_allocation'; END IF;
END $$;

CREATE FUNCTION retail._queue_order_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, retail AS $$
DECLARE old_row jsonb; new_row jsonb; k record;
BEGIN
  IF TG_OP<>'INSERT' THEN old_row=to_jsonb(OLD); END IF;
  IF TG_OP<>'DELETE' THEN new_row=to_jsonb(NEW); END IF;
  FOR k IN SELECT DISTINCT v->>'org_id' AS org_id, COALESCE(v->>'order_id',v->>'id') AS order_id
           FROM (VALUES (old_row),(new_row)) rows(v) WHERE v IS NOT NULL ORDER BY 1,2 LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended(k.org_id || '/' || k.order_id,0));
    INSERT INTO retail._pending_checks VALUES (txid_current(),k.org_id,k.order_id) ON CONFLICT DO NOTHING;
  END LOOP;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION retail._validate_pending_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, retail AS $$
BEGIN
  PERFORM retail._check_order_v1(NEW.org_id,NEW.order_id);
  DELETE FROM retail._pending_checks WHERE transaction_id=NEW.transaction_id AND org_id=NEW.org_id AND order_id=NEW.order_id;
  RETURN NULL;
END $$;

CREATE CONSTRAINT TRIGGER validate_order_at_commit
AFTER INSERT ON retail._pending_checks DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION retail._validate_pending_v1();

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['orders','order_items','payments','payment_allocations','refunds'] LOOP
    EXECUTE format('CREATE TRIGGER queue_order_check BEFORE INSERT OR UPDATE OR DELETE ON retail.%I FOR EACH ROW EXECUTE FUNCTION retail._queue_order_v1()',t);
  END LOOP;
END $$;

REVOKE ALL ON FUNCTION retail._check_order_v1(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION retail._queue_order_v1() FROM PUBLIC;
REVOKE ALL ON FUNCTION retail._validate_pending_v1() FROM PUBLIC;

CREATE VIEW retail.metric_events WITH (security_invoker=true) AS
SELECT a.org_id, a.order_id, o.channel_id, o.region_id, i.category_snapshot AS category,
       p.succeeded_at AS occurred_at, 'payment'::text AS kind, a.amount_cents
FROM retail.payment_allocations a
JOIN retail.payments p ON p.org_id=a.org_id AND p.id=a.payment_id
JOIN retail.order_items i ON i.org_id=a.org_id AND i.id=a.order_item_id
JOIN retail.orders o ON o.org_id=a.org_id AND o.id=a.order_id
WHERE p.status='succeeded'
UNION ALL
SELECT r.org_id, r.order_id, o.channel_id, o.region_id, i.category_snapshot,
       r.succeeded_at, 'refund'::text, r.amount_cents
FROM retail.refunds r
JOIN retail.order_items i ON i.org_id=r.org_id AND i.id=r.order_item_id
JOIN retail.orders o ON o.org_id=r.org_id AND o.id=r.order_id
WHERE r.status='succeeded';

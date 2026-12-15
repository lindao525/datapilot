"""Reviewed September synthetic-business example, also used by acceptance checks."""

CHANNEL_NET_SQL = """
WITH september AS (
    SELECT channel_id, kind, amount_cents
    FROM retail.metric_events
    WHERE occurred_at >= CAST('2026-09-01T00:00:00+08:00' AS TIMESTAMPTZ)
      AND occurred_at < CAST('2026-10-01T00:00:00+08:00' AS TIMESTAMPTZ)
)
SELECT channel_id,
       COALESCE(SUM(CASE WHEN kind = 'payment' THEN amount_cents ELSE -amount_cents END), 0)
       AS net_cents
FROM september
GROUP BY channel_id
ORDER BY channel_id
"""

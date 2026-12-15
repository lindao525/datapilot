"""Trusted local benchmark SQL; never called by HTTP or MCP request handlers."""

import sqlalchemy as sa
from sqlalchemy.sql import operators, visitors
from sqlalchemy.sql.elements import BinaryExpression, BindParameter

from datapilot.semantic.execute import EVENTS, compile_query


def compile_baseline_query(plan, scope, catalog, period, *, grouped, max_groups):
    """Reconstruct the pre-pruning query while retaining every scope predicate.

    Only the top-level event-kind predicate introduced for totals is removed.
    Aggregate FILTER expressions, parameters, dimensions and limits stay intact.
    This helper changes a reviewed SQLAlchemy AST, never untrusted SQL text.
    """
    query, parameters = compile_query(
        plan, scope, catalog, period, grouped=grouped, max_groups=max_groups
    )
    if grouped:
        return query, parameters
    where = query.whereclause
    criteria = (where,) if isinstance(where, BinaryExpression) else tuple(where.get_children())
    targets = [
        criterion
        for criterion in criteria
        if isinstance(criterion, BinaryExpression)
        and criterion.operator is operators.eq
        and criterion.left.compare(EVENTS.c.kind)
        and isinstance(criterion.right, BindParameter)
        and criterion.right.value in {"payment", "refund"}
    ]
    if len(targets) > 1:
        raise ValueError("unexpected multiple event-pruning predicates")
    if not targets:
        return query, parameters
    target = targets[0]
    baseline = visitors.replacement_traverse(
        query, {}, lambda node: sa.true() if node is target else None
    )
    return baseline, parameters

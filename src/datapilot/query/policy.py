"""Fail-closed SQL subset. Every physical source is replaced by a trusted scoped view."""

import logging
import re
from dataclasses import dataclass

import sqlglot
from sqlglot import exp
from sqlglot.errors import ErrorLevel, OptimizeError, ParseError, UnsupportedError
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import Scope, traverse_scope
from sqlglot.tokens import TokenType

from datapilot.semantic.catalog import digest, load_catalog, validate_scope
from datapilot.semantic.errors import SemanticError

POLICY_VERSION = "postgres-events-v1"
# SQLGlot's unsupported-command warnings can echo the candidate text.
logging.getLogger("sqlglot").setLevel(logging.ERROR)
# Unknown syntax, including future SQLGlot node classes, is denied until reviewed.
ALLOWED_NODES = frozenset(
    "Select Union Intersect Except Subquery With CTE From Table TableAlias Identifier "
    "Column Alias Literal Null Boolean Star Where Group Having Order Ordered Limit Offset "
    "Join Distinct Filter Paren And Or Not EQ NEQ GT GTE LT LTE Is In Between Exists "
    "Add Sub Mul Div Neg Case If Cast DataType DataTypeParam Var AtTimeZone "
    "Sum Count Min Max Avg Abs Round Coalesce Nullif Greatest Least Extract TimestampTrunc".split()
)
ALLOWED_ARGS = {
    exp.Select: {
        "expressions",
        "from_",
        "joins",
        "where",
        "group",
        "having",
        "order",
        "limit",
        "offset",
        "distinct",
        "with_",
    },
    exp.Table: {"this", "db", "alias"},
    exp.Join: {"this", "on", "side", "kind"},
    exp.With: {"expressions"},
    exp.CTE: {"this", "alias", "materialized"},
    exp.Subquery: {"this", "alias"},
}
CAST_TYPES = {
    exp.DataType.Type.BIGINT,
    exp.DataType.Type.INT,
    exp.DataType.Type.DECIMAL,
    exp.DataType.Type.DOUBLE,
    exp.DataType.Type.TEXT,
    exp.DataType.Type.DATE,
    exp.DataType.Type.TIMESTAMP,
    exp.DataType.Type.TIMESTAMPTZ,
    exp.DataType.Type.BOOLEAN,
}
TIME_UNITS = {"YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE", "SECOND"}
BASE_COLUMNS = {"order_id", "occurred_at", "kind", "amount_cents"}


@dataclass(frozen=True)
class QueryLimits:
    max_sql_bytes: int = 8192
    max_tokens: int = 1500
    max_nodes: int = 400
    max_depth: int = 40
    max_sources: int = 4
    max_joins: int = 2
    max_rows: int = 200
    max_result_bytes: int = 262144
    statement_timeout_ms: int = 3000
    lock_timeout_ms: int = 1000
    max_plan_cost: int = 100000
    max_plan_rows: int = 1000000

    def __post_init__(self):
        # Only application code can supply limits, never the SQL/tool caller.
        if any(type(value) is not int or value < 1 for value in vars(self).values()):
            raise ValueError("query limits must be positive integers")
        if self.statement_timeout_ms > 3000 or self.lock_timeout_ms > 1000:
            raise ValueError("query timeout cannot exceed the reader service boundary")


@dataclass(frozen=True)
class CheckedQuery:
    sql: str
    parameters: dict
    fingerprint: str
    scope_sha256: str
    source_count: int


DEFAULT_LIMITS = QueryLimits()


def deny(code="sql_not_allowed", message="SQL包含未获准的语法、对象或函数"):
    raise SemanticError(code, message)


def check_tree(tree, limits):
    if not isinstance(tree, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        deny()
    nodes = list(tree.walk())
    if len(nodes) > limits.max_nodes or any(node.depth > limits.max_depth for node in nodes):
        deny("query_too_complex", "SQL结构超过复杂度限制")
    if sum(isinstance(node, exp.Join) for node in nodes) > limits.max_joins:
        deny("query_too_complex", "关联数量超过限制")
    for node in nodes:
        if type(node).__name__ not in ALLOWED_NODES:
            deny()
        accepted = ALLOWED_ARGS.get(type(node))
        if accepted is not None and any(
            value and key not in accepted for key, value in node.args.items()
        ):
            deny()
        if isinstance(node, exp.Identifier) and (
            not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", node.name) or node.name.startswith("_dp_")
        ):
            deny()
        if isinstance(node, exp.TableAlias) and node.args.get("columns"):
            deny()  # Avoid alias-column rewriting ambiguity; SELECT explicit aliases instead.
        if isinstance(node, exp.Star) and not (
            isinstance(node.parent, exp.Count)
            and node.parent.this is node
            and not any(node.args.values())
        ):
            deny("column_not_allowed", "请显式列出授权列，只有COUNT(*)允许星号")
        if isinstance(node, exp.Literal):
            if len(str(node.this).encode()) > 1024:
                deny("query_too_complex", "SQL常量过长")
            if not node.is_string and not re.fullmatch(r"\d{1,18}(?:\.\d{1,12})?", node.this):
                deny()
        if isinstance(node, exp.DataType):
            if node.this not in CAST_TYPES or node.args.get("nested"):
                deny()
            if len(node.expressions) > 2:
                deny()
            for parameter in node.expressions:
                if (
                    not isinstance(parameter, exp.DataTypeParam)
                    or not isinstance(parameter.this, exp.Literal)
                    or not parameter.this.is_int
                    or not 0 <= int(parameter.this.this) <= 38
                ):
                    deny()
        if isinstance(node, exp.Var) and node.name.upper() not in TIME_UNITS:
            deny()
        if isinstance(node, exp.Join):
            if node.args.get("kind", "").upper() not in ("", "INNER", "CROSS"):
                deny()
            if node.args.get("side", "").upper() not in ("", "LEFT", "RIGHT", "FULL"):
                deny()
        if isinstance(node, (exp.Limit, exp.Offset)):
            value = node.expression
            maximum = limits.max_rows if isinstance(node, exp.Limit) else 1000
            if not isinstance(value, exp.Literal) or not value.is_int:
                deny()
            if not 0 <= int(value.this) <= maximum:
                deny("query_too_complex", "LIMIT或OFFSET超过允许范围")
    if any(len(select.expressions) > 32 for select in tree.find_all(exp.Select)):
        deny("query_too_complex", "输出列过多")


def parse_candidate(sql, limits):
    if not isinstance(sql, str) or not sql.strip():
        deny("invalid_sql", "SQL为空或超过字节上限")
    try:
        if len(sql.encode("utf-8")) > limits.max_sql_bytes:
            deny("invalid_sql", "SQL为空或超过字节上限")
    except UnicodeError:
        deny("invalid_sql", "SQL必须是合法UTF-8文本")
    try:
        tokens = sqlglot.tokenize(sql, read="postgres")
        if len(tokens) > limits.max_tokens:
            deny("query_too_complex", "SQL超过词元限制")
        depth = 0
        for token in tokens:
            if token.token_type == TokenType.L_PAREN:
                depth += 1
                if depth > limits.max_depth:
                    deny("query_too_complex", "SQL嵌套过深")
            elif token.token_type == TokenType.R_PAREN:
                depth -= 1
        semicolons = [token for token in tokens if token.token_type == TokenType.SEMICOLON]
        if semicolons and (len(semicolons) != 1 or semicolons[0] is not tokens[-1]):
            deny("multiple_statements", "只允许一条查询语句")
        text = sql[: semicolons[0].start] if semicolons else sql
        statements = sqlglot.parse(text, read="postgres", error_level=ErrorLevel.RAISE)
        # Empty trailing statements are also denied; one optional terminating ';' is accepted.
        if len(statements) != 1 or statements[0] is None:
            deny("multiple_statements", "只允许一条查询语句")
        tree = statements[0]
        check_tree(tree, limits)
        for node in tree.walk():
            node.comments = None
        return tree
    except (sqlglot.errors.TokenError, ParseError, RecursionError):
        deny("invalid_sql", "无法解析为受支持的PostgreSQL查询")


def check_query(sql, scope, *, catalog=None, limits=DEFAULT_LIMITS):
    catalog = catalog or load_catalog()
    if catalog != load_catalog(catalog.version):
        deny("stale_catalog", "指标目录已变化，请重新获取")
    validate_scope(scope, catalog)
    # Arbitrary arithmetic over base amounts cannot enforce formula-level entitlements.
    # Partial metric principals must use execute_plan, never this raw-SQL path.
    if scope.metric_ids != frozenset(metric.id for metric in catalog.metrics):
        deny("sql_access_not_granted", "当前身份须使用结构化指标查询，不能执行自由SQL")
    columns = BASE_COLUMNS | {
        item.column for item in catalog.dimensions if item.id in scope.dimension_ids
    }
    tree = parse_candidate(sql, limits)
    # Resolve CTE names before checking physical sources. A CTE does not grant access
    # to its definition's physical tables; each nested scope is inspected separately.
    physical = []
    try:
        for query_scope in traverse_scope(tree):
            for table in query_scope.tables:
                source = query_scope.sources.get(table.alias_or_name)
                if isinstance(source, Scope) and not table.db:
                    continue
                if table.db != "retail" or table.name != "metric_events" or table.catalog:
                    deny("source_not_allowed", "查询数据源不在授权目录")
                physical.append(table)
        if not physical:
            deny("source_not_allowed", "查询必须读取授权经营数据源")
        if len(physical) > limits.max_sources:
            deny("query_too_complex", "数据源引用数量超过限制")
        # Schema-aware qualification rejects unknown/ambiguous columns, including CTE outputs.
        schema = {
            "retail": {
                "metric_events": {
                    item.name: item.datatype
                    for item in catalog.dataset.column_types
                    if item.name in columns
                }
            }
        }
        tree = qualify(
            tree,
            dialect="postgres",
            schema=schema,
            expand_stars=False,
            infer_schema=False,
            allow_partial_qualification=False,
        )
    except (OptimizeError, RecursionError):
        deny("column_not_allowed", "列不存在、未获授权或引用不明确")
    # A second scope traversal follows the qualified tree, never stale node references.
    physical = []
    for query_scope in traverse_scope(tree):
        for table in query_scope.tables:
            source = query_scope.sources.get(table.alias_or_name)
            if isinstance(source, Scope) and not table.db:
                continue
            if table.db != "retail" or table.name != "metric_events":
                deny("source_not_allowed", "查询数据源不在授权目录")
            physical.append(table)
        names = [item.alias_or_name for item in query_scope.expression.selects]
        if len(set(names)) != len(names):
            deny("column_not_allowed", "输出列名称必须唯一，请使用明确别名")
    parameters = {"dp_org": scope.org_id}
    # Bind every candidate string as data. SQLGlot's normalized SQL, rather than the
    # original text, is executed; no user placeholders or arbitrary SQL fragments survive.
    for index, literal in enumerate(list(tree.find_all(exp.Literal))):
        if literal.is_string:
            key = f"dp_value_{index}"
            parameters[key] = literal.this
            literal.replace(exp.Placeholder(this=key))
    predicate = exp.column("org_id").eq(exp.Placeholder(this="dp_org"))
    dimension_map = {item.id: item.column for item in catalog.dimensions}
    for index, condition in enumerate(scope.mandatory_filters):
        placeholders = []
        for number, value in enumerate(condition.values):
            key = f"dp_filter_{index}_{number}"
            parameters[key] = value
            placeholders.append(exp.Placeholder(this=key))
        predicate = exp.and_(
            predicate,
            exp.In(this=exp.column(dimension_map[condition.dimension]), expressions=placeholders),
        )
    for table in physical:
        scoped = (
            exp.select(*(exp.column(name) for name in sorted(columns)))
            .from_(
                exp.Table(this=exp.to_identifier("metric_events"), db=exp.to_identifier("retail"))
            )
            .where(predicate.copy())
        )
        table.replace(scoped.subquery(alias=table.alias_or_name, copy=False))
    # Bound the top-level result independently of candidate LIMIT and server cursor.
    bounded = exp.select("*").from_(tree.subquery("_dp_result")).limit(limits.max_rows + 1)
    try:
        compiled = bounded.sql(dialect="postgres", unsupported_level=ErrorLevel.RAISE)
    except UnsupportedError:
        deny()
    return CheckedQuery(
        sql=compiled,
        parameters=parameters,
        fingerprint=digest(
            {
                "sql": compiled,
                "scope": digest(scope),
                "policy": POLICY_VERSION,
                "parameters": parameters,
                "catalog": digest(catalog),
                "limits": vars(limits),
            }
        ),
        scope_sha256=digest(scope),
        source_count=len(physical),
    )

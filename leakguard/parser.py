"""SQL AST normalizer (implementation plan Phase 1 / paper Section 5.2).

Uses SQLGlot's optimizer to resolve aliases, inline CTEs and derived-table
subqueries, and qualify columns, so that syntactically different but
semantically equivalent queries (aliasing, CTEs, nested subqueries,
predicate reordering) map onto the same canonical descriptor. This is what
lets support extraction (leakguard.support) be robust to the "syntactic
obfuscation" attack family in the paper (Experiment D).

Only a read-only SQL fragment is supported: a single SELECT, optionally
with joins, a conjunctive WHERE clause, GROUP BY, and additive aggregates
(SUM / AVG / COUNT) over one designated sensitive column, plus public
output columns. Anything else raises UnsupportedQueryError so the caller
can apply a conservative fallback (see leakguard.detector).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

import sqlglot
from sqlglot import exp
from sqlglot.optimizer import optimize


class UnsupportedQueryError(Exception):
    """Raised when a query falls outside the supported linear SQL fragment."""


class SQLSyntaxError(Exception):
    """Raised when SQL fails to parse."""


AGG_FUNCS = {
    exp.Sum: "SUM",
    exp.Avg: "AVG",
    exp.Count: "COUNT",
}


@dataclass
class AggregateRef:
    func: str                 # SUM | AVG | COUNT
    column: Optional[str]     # None for COUNT(*)
    table: Optional[str]
    output_alias: str
    distinct: bool = False


@dataclass
class JoinRef:
    table: str
    alias: str
    on_sql: str


@dataclass
class QueryDescriptor:
    """Canonical descriptor phi(q) = (T, C, P, G, A, J, O) from paper Sec 5.2."""

    raw_sql: str
    canonical_sql: str
    base_table: str
    base_alias: str
    joins: List[JoinRef]
    where_sql: Optional[str]          # fully qualified predicate, or None
    group_by: List[str]               # fully qualified column names
    aggregates: List[AggregateRef]
    raw_output_columns: List[str]     # non-aggregated output columns (qualified)
    tables: List[str] = field(default_factory=list)

    @property
    def is_grouped(self) -> bool:
        return len(self.group_by) > 0


def _qualified_name(col: exp.Column) -> str:
    table = col.table
    name = col.name
    return f"{table}.{name}" if table else name


def normalize(sql: str, schema: Dict[str, Dict[str, str]], dialect: str = "postgres") -> QueryDescriptor:
    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception as e:  # sqlglot raises its own ParseError subclasses
        raise SQLSyntaxError(str(e)) from e

    if not isinstance(ast, (exp.Select,)):
        raise UnsupportedQueryError("Only single read-only SELECT statements are supported.")

    # Reject write / DDL / multi-statement constructs outright (defense in depth;
    # sqlglot.parse_one already only returns one statement).
    forbidden = (exp.Insert, exp.Update, exp.Delete, exp.Create, exp.Drop, exp.Alter)
    if isinstance(ast, forbidden):
        raise UnsupportedQueryError("Only read-only SELECT is supported.")

    try:
        optimized = optimize(ast, schema=schema, dialect=dialect)
    except Exception as e:
        raise UnsupportedQueryError(f"Could not canonicalize query: {e}") from e

    if not isinstance(optimized, exp.Select):
        raise UnsupportedQueryError("Only single SELECT queries are supported after canonicalization.")

    # Reject constructs outside the supported fragment.
    if optimized.args.get("with_") or optimized.args.get("with") or optimized.find(exp.With):
        raise UnsupportedQueryError("Unresolved CTE after optimization.")
    if any(optimized.find_all(exp.Union, exp.Except, exp.Intersect)):
        raise UnsupportedQueryError("Set operations are not supported.")
    if optimized.find(exp.Window):
        raise UnsupportedQueryError("Window functions are outside the supported linear fragment.")
    if optimized.find(exp.Subquery) or optimized.find(exp.Exists):
        raise UnsupportedQueryError("Unresolved nested subquery after optimization.")

    from_expr = optimized.args.get("from_") or optimized.args.get("from") or optimized.find(exp.From)
    if from_expr is None:
        raise UnsupportedQueryError("Query has no FROM clause.")
    base_table_exp = from_expr.this
    if not isinstance(base_table_exp, exp.Table):
        raise UnsupportedQueryError("Unsupported FROM clause shape.")
    base_table = base_table_exp.name
    base_alias = base_table_exp.alias_or_name

    joins: List[JoinRef] = []
    tables = [base_table]
    for j in optimized.args.get("joins") or []:
        jt = j.this
        if not isinstance(jt, exp.Table):
            raise UnsupportedQueryError("Only direct table joins are supported (no lateral/subquery joins).")
        on = j.args.get("on")
        if on is None:
            raise UnsupportedQueryError("Joins must have an explicit ON condition.")
        joins.append(JoinRef(table=jt.name, alias=jt.alias_or_name, on_sql=on.sql(dialect=dialect)))
        tables.append(jt.name)

    where = optimized.args.get("where")
    where_sql = where.this.sql(dialect=dialect) if where else None

    group = optimized.args.get("group")
    group_by: List[str] = []
    if group:
        for g in group.expressions:
            if isinstance(g, exp.Column):
                group_by.append(_qualified_name(g))
            else:
                raise UnsupportedQueryError("Only plain-column GROUP BY is supported.")

    having = optimized.args.get("having")
    if having is not None:
        raise UnsupportedQueryError("HAVING is reserved for LeakGuardSQL's own repair rewrites.")

    aggregates: List[AggregateRef] = []
    raw_output_columns: List[str] = []

    for sel in optimized.expressions:
        target = sel.this if isinstance(sel, exp.Alias) else sel
        alias = sel.alias if isinstance(sel, exp.Alias) else (target.name if isinstance(target, exp.Column) else "expr")

        agg_type = type(target)
        if agg_type in AGG_FUNCS:
            func_name = AGG_FUNCS[agg_type]
            distinct = bool(getattr(target, "args", {}).get("distinct"))
            inner = target.this
            if inner is None or isinstance(inner, exp.Star):
                if func_name != "COUNT":
                    raise UnsupportedQueryError(f"{func_name}(*) is not supported.")
                aggregates.append(AggregateRef(func="COUNT", column=None, table=None,
                                                output_alias=alias, distinct=distinct))
            elif isinstance(inner, exp.Column):
                aggregates.append(AggregateRef(
                    func=func_name, column=inner.name, table=inner.table or base_alias,
                    output_alias=alias, distinct=distinct,
                ))
            else:
                raise UnsupportedQueryError(
                    f"{func_name} over a computed expression is outside the supported fragment."
                )
        elif isinstance(target, (exp.Min, exp.Max)):
            raise UnsupportedQueryError("MIN/MAX are outside the linear-reconstruction fragment.")
        elif isinstance(target, exp.Column):
            raw_output_columns.append(_qualified_name(target))
        else:
            raise UnsupportedQueryError(f"Unsupported select expression: {target.sql(dialect=dialect)}")

    if not aggregates and not group_by:
        # Pure row-level SELECT with no aggregation -> handled entirely by RBAC,
        # never enters the linear-constraint engine.
        pass

    return QueryDescriptor(
        raw_sql=sql,
        canonical_sql=optimized.sql(dialect=dialect),
        base_table=base_table,
        base_alias=base_alias,
        joins=joins,
        where_sql=where_sql,
        group_by=group_by,
        aggregates=aggregates,
        raw_output_columns=raw_output_columns,
        tables=tables,
    )

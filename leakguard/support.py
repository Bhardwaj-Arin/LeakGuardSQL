"""Support / provenance extraction (implementation plan Phase 2, paper Sec 4/8.3).

The trusted mediator rewrites the analyst's query into a hidden query that
reveals only *which* sensitive subjects contributed to the aggregate, and
with what multiplicity (join fan-out), never the sensitive values
themselves. This hidden query is executed with a trusted DB credential and
its result is never returned to the caller.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .parser import QueryDescriptor
from .policy import SensitiveColumn

Coefficient = int


@dataclass
class GroupSupport:
    """Support for one output group (a session with no GROUP BY has exactly one)."""

    group_key: Tuple  # tuple of group-by values, () if ungrouped
    coeffs: Dict[int, Coefficient]  # subject_id -> multiplicity contributing to this group
    cohort_size: int  # number of distinct protected subjects in this group


def _quote_ident(name: str) -> str:
    if not name.replace("_", "").isalnum():
        raise ValueError(f"Unsafe identifier rejected: {name!r}")
    return f'"{name}"'


def _table_alias_for(descriptor: QueryDescriptor, table_name: str) -> Optional[str]:
    if descriptor.base_table == table_name:
        return descriptor.base_alias
    for j in descriptor.joins:
        if j.table == table_name:
            return j.alias
    return None


def build_support_sql(descriptor: QueryDescriptor, sensitive: SensitiveColumn, dialect: str = "postgres") -> str:
    """Build the hidden, trusted support query.

    SELECT <subject_key>, <group_by...>, COUNT(*) AS mult
    FROM <base> [JOIN ...]
    WHERE <predicate>
    GROUP BY <subject_key>, <group_by...>
    """
    alias = _table_alias_for(descriptor, sensitive.table)
    if alias is None:
        raise ValueError(
            f"Sensitive table '{sensitive.table}' is not referenced by this query; "
            "no protected data can be touched."
        )

    subject_expr = f"{_quote_ident(alias)}.{_quote_ident(sensitive.subject_key)}"

    from_sql = f'"{descriptor.base_table}" AS {_quote_ident(descriptor.base_alias)}'
    join_sql_parts = []
    for j in descriptor.joins:
        join_sql_parts.append(f'JOIN "{j.table}" AS {_quote_ident(j.alias)} ON {j.on_sql}')
    join_sql = " ".join(join_sql_parts)

    where_sql = f"WHERE {descriptor.where_sql}" if descriptor.where_sql else ""

    group_cols = [subject_expr] + list(descriptor.group_by)
    group_cols_sql = ", ".join(group_cols)

    select_cols = [f"{subject_expr} AS subject_id"]
    for i, g in enumerate(descriptor.group_by):
        select_cols.append(f"{g} AS group_col_{i}")
    select_cols.append("COUNT(*) AS mult")
    select_sql = ", ".join(select_cols)

    sql = (
        f"SELECT {select_sql} FROM {from_sql} {join_sql} {where_sql} "
        f"GROUP BY {group_cols_sql}"
    )
    return sql


def extract_support(
    descriptor: QueryDescriptor,
    sensitive: SensitiveColumn,
    conn,
) -> List[GroupSupport]:
    """Execute the hidden support query with a trusted connection and shape the
    result into one GroupSupport per output group. Never returns sensitive
    values -- only subject identifiers and multiplicities."""

    sql = build_support_sql(descriptor, sensitive)
    with conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()

    n_group_cols = len(descriptor.group_by)
    by_group: Dict[Tuple, Dict[int, Coefficient]] = {}
    for row in rows:
        subject_id = row[0]
        group_key = tuple(row[1 : 1 + n_group_cols])
        mult = row[1 + n_group_cols]
        by_group.setdefault(group_key, {})[subject_id] = mult

    return [
        GroupSupport(group_key=gk, coeffs=coeffs, cohort_size=len(coeffs))
        for gk, coeffs in by_group.items()
    ]

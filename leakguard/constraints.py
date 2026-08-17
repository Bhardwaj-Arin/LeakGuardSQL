"""Convert query supports into linear constraint rows (paper Sec 5.3).

`SUM` and `AVG` are canonicalized into the same coefficient representation:
for AVG the trusted engine knows the cohort cardinality internally, so the
released average is equivalent to the sum constraint a_S . x = n_S * AVG_S.
Only the coefficient structure (which protected cells, with what
multiplicity) matters for the reconstruction *test*; the numeric right-hand
side is kept only for repair bookkeeping and logging.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .parser import QueryDescriptor
from .policy import SensitiveColumn
from .support import GroupSupport

ProtectedCell = Tuple[str, object, str]  # (table, primary_key_value, column)


@dataclass
class ConstraintRow:
    coeffs: Dict[ProtectedCell, int]
    aggregate: str          # "SUM" or "AVG" (both linearized identically)
    group_key: Tuple
    query_id: str
    cohort_size: int
    rhs: float = field(default=None)  # released value this row corresponds to (post-release only)


def _agg_targets_sensitive(descriptor: QueryDescriptor, sensitive: SensitiveColumn):
    """Return the SUM/AVG AggregateRef over the sensitive column, if any."""
    sensitive_alias_candidates = {descriptor.base_alias} | {j.alias for j in descriptor.joins}
    for agg in descriptor.aggregates:
        if agg.func in ("SUM", "AVG") and agg.column == sensitive.column and agg.table in sensitive_alias_candidates:
            return agg
    return None


def touches_sensitive_column(descriptor: QueryDescriptor, sensitive: SensitiveColumn) -> bool:
    return _agg_targets_sensitive(descriptor, sensitive) is not None


def encode_constraints(
    descriptor: QueryDescriptor,
    sensitive: SensitiveColumn,
    supports: List[GroupSupport],
    query_id: str,
) -> List[ConstraintRow]:
    """Encode one ConstraintRow per output group for queries whose aggregate
    targets the sensitive column. Returns [] if the query does not aggregate
    the sensitive column at all (e.g. COUNT(*) only)."""

    agg = _agg_targets_sensitive(descriptor, sensitive)
    if agg is None:
        return []

    rows: List[ConstraintRow] = []
    for gs in supports:
        coeffs: ProtectedCell = {
            (sensitive.table, subject_id, sensitive.column): mult
            for subject_id, mult in gs.coeffs.items()
        }
        rows.append(
            ConstraintRow(
                coeffs=coeffs,
                aggregate=agg.func,
                group_key=gs.group_key,
                query_id=query_id,
                cohort_size=gs.cohort_size,
            )
        )
    return rows

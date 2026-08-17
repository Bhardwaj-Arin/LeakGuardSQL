"""Session-aware release decision (paper Algorithm 1, implementation plan
Phase 3-5). This is the orchestrator: normalize -> RBAC -> support
extraction -> constraint encoding -> leakage detection -> repair/block ->
trusted execution -> commit.

`DefenseConfig` toggles which checks are active so the *same* executor can
reproduce every baseline in the paper's Experiment B / Table "mainresults"
(RBAC-only, cohort-k, pairwise-differencing, LeakGuard-linear,
LeakGuard-full) without duplicating the mediation logic.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import constraints as C
from . import detector as D
from . import repair as R
from .parser import QueryDescriptor, SQLSyntaxError, UnsupportedQueryError, normalize
from .policy import Policy, RolePolicy
from .session import Session, SessionStore
from .support import GroupSupport, extract_support

SUPPRESSED = R.SUPPRESSED
BLOCKED = R.BLOCKED


@dataclass
class DefenseConfig:
    name: str
    enforce_rbac: bool = True
    enforce_min_cohort: bool = False
    enforce_pairwise_diff: bool = False
    enforce_exact_linear: bool = False
    enable_repair: bool = False


BASELINES: Dict[str, DefenseConfig] = {
    "no_defense": DefenseConfig("no_defense", enforce_rbac=False),
    "rbac_only": DefenseConfig("rbac_only", enforce_rbac=True),
    "cohort_k": DefenseConfig("cohort_k", enforce_rbac=True, enforce_min_cohort=True),
    "pairwise_diff": DefenseConfig("pairwise_diff", enforce_rbac=True, enforce_pairwise_diff=True),
    "leakguard_linear": DefenseConfig("leakguard_linear", enforce_rbac=True, enforce_exact_linear=True),
    "leakguard_full": DefenseConfig(
        "leakguard_full",
        enforce_rbac=True,
        enforce_min_cohort=True,
        enforce_exact_linear=True,
        enable_repair=True,
    ),
}


@dataclass
class MediationResult:
    decision: str                 # "released" | "repaired" | "blocked" | "denied"
    query_id: str
    reason: str
    value: Any = None
    repair_type: Optional[str] = None
    newly_reconstructible: List[Any] = field(default_factory=list)
    rank_before: int = -1
    rank_after: int = -1
    support_size: int = 0
    guard_runtime_ms: float = 0.0
    db_runtime_ms: float = 0.0
    canonical_sql: Optional[str] = None


def _rbac_check(descriptor: QueryDescriptor, role: RolePolicy) -> Optional[str]:
    for t in descriptor.tables:
        if not role.is_table_allowed(t, "SELECT"):
            return f"table '{t}' not authorized for role '{role.role}'"
    for col in descriptor.raw_output_columns:
        table_alias, _, col_name = col.rpartition(".")
        for sc in role.sensitive:
            if sc.column == col_name:
                return f"raw sensitive column '{col}' cannot be selected directly"
    return None


def _run_sql(conn, sql: str) -> List[tuple]:
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchall()


def mediate(
    sql: str,
    principal: tuple,
    role: RolePolicy,
    session: Session,
    conn,
    schema: Dict[str, Dict[str, str]],
    defense: DefenseConfig,
    dialect: str = "postgres",
) -> MediationResult:
    t0 = time.perf_counter()
    query_id = uuid.uuid4().hex[:12]

    try:
        descriptor = normalize(sql, schema=schema, dialect=dialect)
    except (SQLSyntaxError, UnsupportedQueryError) as e:
        return MediationResult(decision="denied", query_id=query_id, reason=str(e),
                                guard_runtime_ms=(time.perf_counter() - t0) * 1000)

    if defense.enforce_rbac:
        deny_reason = _rbac_check(descriptor, role)
        if deny_reason:
            return MediationResult(decision="denied", query_id=query_id, reason=deny_reason,
                                    guard_runtime_ms=(time.perf_counter() - t0) * 1000)

    sensitive = None
    for sc in role.sensitive:
        if sc.table in descriptor.tables:
            sensitive = sc
            break

    if sensitive is None or not C.touches_sensitive_column(descriptor, sensitive):
        # No protected numeric attribute is aggregated by this query.
        raw = _execute_raw(conn, descriptor)
        session.query_count += 1
        return MediationResult(
            decision="released", query_id=query_id, reason="no_sensitive_aggregate",
            value=raw, canonical_sql=descriptor.canonical_sql,
            guard_runtime_ms=(time.perf_counter() - t0) * 1000,
        )

    supports: List[GroupSupport] = extract_support(descriptor, sensitive, conn)
    candidate_rows = C.encode_constraints(descriptor, sensitive, supports, query_id)
    support_size = sum(gs.cohort_size for gs in supports)

    surviving_supports = supports
    repair_type = None
    decision = "released"
    reason = ""
    newly: List[Any] = []
    rank_before = rank_after = -1

    if defense.enforce_min_cohort:
        outcome = R.suppress_small_cohorts(supports, role.min_cohort)
        if outcome.status != "released":
            if not defense.enable_repair or outcome.status == "blocked":
                return MediationResult(
                    decision="blocked", query_id=query_id,
                    reason=f"min_cohort_violation(<{role.min_cohort})",
                    repair_type=outcome.repair_type,
                    canonical_sql=descriptor.canonical_sql,
                    guard_runtime_ms=(time.perf_counter() - t0) * 1000,
                )
            surviving_supports = outcome.surviving_supports
            repair_type = outcome.repair_type
            decision = "repaired"
            candidate_rows = C.encode_constraints(descriptor, sensitive, surviving_supports, query_id)

    if defense.enforce_pairwise_diff:
        candidate_sets = [set(r.coeffs.keys()) for r in candidate_rows]
        prior_sets = session.released_supports
        if D.symmetric_difference_flag(candidate_sets, prior_sets, role.max_symmetric_difference):
            return MediationResult(
                decision="blocked", query_id=query_id, reason="pairwise_symmetric_difference",
                canonical_sql=descriptor.canonical_sql,
                guard_runtime_ms=(time.perf_counter() - t0) * 1000,
            )

    if defense.enforce_exact_linear:
        verdict = D.exact_linear_leak(session.committed_rows, candidate_rows, session.known_cells)
        rank_before, rank_after = verdict.rank_before, verdict.rank_after
        if verdict.leaked:
            return MediationResult(
                decision="blocked", query_id=query_id, reason=verdict.reason,
                newly_reconstructible=verdict.newly_reconstructible,
                rank_before=rank_before, rank_after=rank_after,
                canonical_sql=descriptor.canonical_sql,
                guard_runtime_ms=(time.perf_counter() - t0) * 1000,
            )

    db_t0 = time.perf_counter()
    raw_by_group = _execute_grouped(conn, descriptor)
    db_ms = (time.perf_counter() - db_t0) * 1000

    if descriptor.is_grouped:
        value = {}
        surviving_keys = {gs.group_key for gs in surviving_supports}
        for gk, row in raw_by_group.items():
            value[gk] = row if gk in surviving_keys else SUPPRESSED
    else:
        value = raw_by_group.get((), None)

    session.commit(candidate_rows)

    return MediationResult(
        decision=decision, query_id=query_id, reason=reason, value=value,
        repair_type=repair_type, newly_reconstructible=newly,
        rank_before=rank_before, rank_after=rank_after, support_size=support_size,
        canonical_sql=descriptor.canonical_sql,
        guard_runtime_ms=(time.perf_counter() - t0) * 1000, db_runtime_ms=db_ms,
    )


def _execute_raw(conn, descriptor: QueryDescriptor):
    rows = _run_sql(conn, descriptor.canonical_sql)
    return rows


def _execute_grouped(conn, descriptor: QueryDescriptor) -> Dict[tuple, tuple]:
    rows = _run_sql(conn, descriptor.canonical_sql)
    n_group = len(descriptor.group_by)
    result: Dict[tuple, tuple] = {}
    for row in rows:
        gk = tuple(row[:n_group])
        vals = row[n_group:]
        result[gk] = vals
    return result

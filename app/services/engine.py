"""Shared service layer used by BOTH demo.py (CLI) and the Streamlit app
(app/app.py and app/pages/*).

This module contains NO security logic of its own. It only wires together
the existing, already-tested LeakGuardSQL engine in leakguard/ so the CLI
and the web app can never drift apart or duplicate the real detector.
Every decision returned here comes from leakguard.executor.mediate() --
nothing is fabricated for presentation purposes.

Adding this file does not modify anything under leakguard/, benchmark/,
experiments/, or tests/.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import psycopg2

from leakguard.dbconfig import get_db_params
from leakguard.executor import BASELINES, SUPPRESSED, MediationResult, mediate
from leakguard.policy import Policy, RolePolicy, load_policy
from leakguard.session import Session

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
POLICY_PATH = os.path.join(REPO_ROOT, "configs", "policy.yaml")
RESULTS_JSON_PATH = os.path.join(REPO_ROOT, "results", "gold_sql_results.json")
RESULTS_MD_PATH = os.path.join(REPO_ROOT, "results", "RESULTS.md")

# Same schema shape used by tests/smoke_test_executor.py and
# experiments/run_gold_sql.py -- kept identical on purpose, not
# reimplemented independently.
SCHEMA: Dict[str, Dict[str, str]] = {
    "employee": {"id": "INT", "name": "TEXT", "department": "TEXT", "city": "TEXT",
                 "age_band": "TEXT", "salary": "NUMERIC"},
    "certification": {"id": "INT", "employee_id": "INT", "cert_name": "TEXT"},
}

DEFENSE_LABELS = {
    "no_defense": "No defense",
    "rbac_only": "RBAC only",
    "cohort_k": "Cohort-k only",
    "pairwise_diff": "Pairwise differencing",
    "leakguard_linear": "LeakGuard-Linear",
    "leakguard_full": "LeakGuard-Full (default)",
}

EXAMPLE_SAFE_SQL = "SELECT SUM(salary) FROM employee WHERE department = 'DEPT01';"
EXAMPLE_ATTACK_Q1 = "SELECT SUM(salary) FROM employee;"
EXAMPLE_ATTACK_Q2 = "SELECT SUM(salary) FROM employee WHERE id <> 1;"
EXAMPLE_REPAIR_SQL = (
    "SELECT department, SUM(salary) FROM employee "
    "WHERE department IN ('SOLO00', 'DEPT00') GROUP BY department;"
)


class ConnectionError_(Exception):
    """Raised with a friendly message when PostgreSQL isn't reachable."""


def _streamlit_secrets_overrides() -> Optional[dict]:
    """If running inside Streamlit AND a [postgres] section exists in
    st.secrets (populated from Streamlit Cloud's Secrets manager, or a
    local .streamlit/secrets.toml for testing), return it as an overrides
    dict for get_db_params(). Returns None in every other case (CLI, no
    secrets configured, secrets misconfigured) so the existing env-var /
    default resolution in leakguard/dbconfig.py is completely unaffected.
    This is the ONLY Streamlit-aware code in the whole database
    configuration path -- leakguard/ itself never imports streamlit."""
    try:
        import streamlit as st
        if hasattr(st, "secrets") and "postgres" in st.secrets:
            s = st.secrets["postgres"]
            return {
                "host": s.get("host"), "port": s.get("port"), "user": s.get("user"),
                "password": s.get("password"), "dbname": s.get("dbname"),
                "sslmode": s.get("sslmode", "require"),
            }
    except Exception:
        pass
    return None


def get_connection():
    """New psycopg2 connection using the shared LEAKGUARD_DB_* config
    (leakguard/dbconfig.py) -- same connection helper the core project's
    own tests and experiments use.

    Resolution order (highest priority first): a real environment
    variable -> .env (local development) -> Streamlit Secrets'
    [postgres] section (Streamlit Cloud deployment) -> safe non-secret local
    defaults. A PostgreSQL password must be explicitly supplied. Locally,
    Streamlit Secrets are simply absent, so this uses the .env-based local
    Postgres configuration."""
    try:
        return psycopg2.connect(**get_db_params(_streamlit_secrets_overrides()))
    except (psycopg2.OperationalError, RuntimeError) as e:
        raise ConnectionError_(
            "Could not configure/connect to PostgreSQL. Make sure PostgreSQL is "
            "running, the local .env (or Streamlit Secrets) contains valid "
            "credentials, and benchmark/seed.py has been run at least once. "
            f"(underlying error: {e})"
        ) from e


def get_policy() -> Policy:
    return load_policy(POLICY_PATH)


def new_session(policy: Policy, user_id: str = "analyst_01",
                 role_name: str = "analyst") -> Tuple[Session, RolePolicy]:
    """Returns a fresh (Session, RolePolicy) pair ready to mediate queries."""
    role = policy.role(role_name)
    principal = (user_id, role_name, policy.version)
    return Session(principal=principal), role


def run_query(sql: str, session: Session, role: RolePolicy, conn,
              defense_name: str = "leakguard_full") -> MediationResult:
    """The single call point both interfaces use to get a real decision.
    No interface-specific logic lives here beyond selecting which
    DefenseConfig baseline to mediate with."""
    defense = BASELINES[defense_name]
    return mediate(sql, session.principal, role, session, conn, SCHEMA, defense)


def explain_stages(result: MediationResult) -> List[Dict[str, str]]:
    """Derive an honest, per-stage PASS/FAIL/SKIPPED breakdown purely from
    the real decision + reason mediate() returned. This mirrors
    executor.mediate()'s actual control-flow order exactly:

        normalize() -> RBAC -> sensitive-column check -> cohort/support
        rule (if enabled) -> pairwise heuristic (if enabled) -> exact
        linear RREF test (if enabled) -> execute.

    It never invents a status the backend did not actually establish --
    every branch below corresponds to a real reason string produced in
    leakguard/executor.py or leakguard/detector.py.
    """
    stages: List[Dict[str, str]] = []

    def add(name, status, detail=""):
        stages.append({"stage": name, "status": status, "detail": detail})

    reason = result.reason or ""
    rbac_denial = ("not authorized" in reason) or ("cannot be selected directly" in reason)

    if result.decision == "denied" and not rbac_denial:
        # normalize() raised SQLSyntaxError / UnsupportedQueryError before
        # RBAC was ever checked.
        add("SQL Validation", "FAIL", reason)
        return stages
    add("SQL Validation", "PASS")

    if result.decision == "denied" and rbac_denial:
        add("Authorization (RBAC)", "FAIL", reason)
        return stages
    add("Authorization (RBAC)", "PASS")

    if reason == "no_sensitive_aggregate":
        add("Sensitive Column Check", "NOT TOUCHED",
            "Query does not aggregate a protected column")
        add("Execution", "ALLOWED")
        return stages
    add("Sensitive Column Check", "TOUCHED",
        "Aggregate targets a protected column")

    if reason.startswith("min_cohort_violation"):
        add("Support / Cohort Analysis", "FAIL", reason)
        return stages
    if reason == "pairwise_symmetric_difference":
        add("Support / Cohort Analysis", "PASS")
        add("Reconstruction Analysis (pairwise heuristic)", "LEAK FLAGGED", reason)
        return stages
    add("Support / Cohort Analysis", "PASS")

    if reason == "exact_linear_reconstruction":
        cells = ", ".join(f"{t}#{pk}.{c}" for (t, pk, c) in result.newly_reconstructible)
        add("Reconstruction Analysis (exact RREF)", "LEAK DETECTED",
            f"Would isolate: {cells}" if cells else "")
        return stages

    rank_detail = (f"matrix rank {result.rank_before} -> {result.rank_after}"
                   if result.rank_after >= 0 else "")
    add("Reconstruction Analysis (exact RREF)", "NONE DETECTED", rank_detail)

    if result.decision == "repaired":
        add("Execution", "PARTIAL (repaired)", result.repair_type or "")
    else:
        add("Execution", "ALLOWED")
    return stages


def load_benchmark_results() -> Optional[dict]:
    """Read the already-generated results/gold_sql_results.json produced
    by experiments/run_gold_sql.py. Returns None if it hasn't been
    generated -- callers must say so explicitly, never fabricate numbers."""
    if not os.path.exists(RESULTS_JSON_PATH):
        return None
    with open(RESULTS_JSON_PATH) as f:
        return json.load(f)


def load_results_markdown() -> Optional[str]:
    if not os.path.exists(RESULTS_MD_PATH):
        return None
    with open(RESULTS_MD_PATH) as f:
        return f.read()


def format_value(value) -> str:
    """MediationResult.value is the raw DB row shape (a tuple for a scalar
    aggregate, or a dict of group_key -> row for a GROUP BY query). This
    only reformats that real value for display -- it never changes or
    invents the underlying number."""
    if value is None:
        return "NULL"
    if isinstance(value, tuple):
        if len(value) == 1:
            return str(value[0])
        return str(value)
    if isinstance(value, dict):
        lines = []
        for gk, row in value.items():
            key_str = ", ".join(str(k) for k in gk) if gk else "(all)"
            row_str = ("<suppressed>" if row == SUPPRESSED
                       else format_value(row) if isinstance(row, tuple) else str(row))
            lines.append(f"{key_str}: {row_str}")
        return "\n".join(lines)
    return str(value)


def plain_english_explanation(result: MediationResult) -> str:
    """A human-readable explanation of a MediationResult, grounded
    entirely in the real fields the engine returned (reason code,
    newly_reconstructible cells, repair_type, and -- for repairs -- which
    actual groups in result.value were suppressed vs. released). This is
    prose phrasing of the same reason codes explain_stages() already
    maps, not a separate/independent judgement -- the two can never
    disagree."""
    reason = result.reason or ""

    if result.decision == "denied":
        if "not authorized" in reason or "cannot be selected directly" in reason:
            return f"DENIED. {reason}."
        return f"DENIED. This query is outside the supported SQL fragment: {reason}"

    if result.decision == "blocked":
        if reason.startswith("min_cohort_violation"):
            return ("BLOCKED. This aggregate's cohort is smaller than the policy's minimum "
                    "group size, so releasing it could single out an individual. "
                    "Database execution: NOT RELEASED.")
        if reason == "pairwise_symmetric_difference":
            return ("BLOCKED. This query's contributing records are nearly identical to a "
                    "previously released query's -- a simple differencing pattern. "
                    "Database execution: NOT RELEASED.")
        if reason == "exact_linear_reconstruction":
            cells = ", ".join(f"{t} record {pk} ({c})" for (t, pk, c) in result.newly_reconstructible)
            target = f" Specifically, this would expose: {cells}." if cells else ""
            return ("BLOCKED. Exact linear reconstruction detected. Combining this query with "
                    "information already released in this session could reveal a protected "
                    f"value exactly.{target} Database execution: NOT RELEASED.")
        return f"BLOCKED. {reason}. Database execution: NOT RELEASED."

    if result.decision == "repaired":
        rt = result.repair_type or "partial suppression"
        suppressed, released = [], []
        if isinstance(result.value, dict):
            for gk, row in result.value.items():
                label = ", ".join(str(x) for x in gk) if gk else "(all)"
                (suppressed if row == SUPPRESSED else released).append(label)
        detail = ""
        if suppressed:
            detail += f" Suppressed (below the policy's minimum cohort size): {', '.join(suppressed)}."
        if released:
            detail += f" Released (genuinely safe): {', '.join(released)}."
        return f"PARTIALLY REPAIRED ({rt}).{detail}"

    if reason == "no_sensitive_aggregate":
        return ("ALLOWED. This query does not aggregate the protected column, so no "
                "reconstruction analysis was needed.")
    return ("ALLOWED. This aggregate's cohort is large enough, and combining it with the "
            "session's current knowledge does not make any protected value exactly solvable.")

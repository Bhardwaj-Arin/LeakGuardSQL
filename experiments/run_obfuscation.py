"""Experiment D: SQL obfuscation resistance (paper Sec 6.3 / implementation
plan Phase 7). Rewrites the same complement-differencing attack using
aliases, CTEs, nested subqueries, and reordered predicates, and checks
that leakguard_full still blocks the leaking query -- because the defense
depends on extracted support (which base rows/subjects contributed), not
on SQL surface syntax.
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import psycopg2

from leakguard.dbconfig import get_db_params
from leakguard.executor import BASELINES, mediate
from leakguard.policy import load_policy
from leakguard.session import Session

SCHEMA = {
    "employee": {"id": "INT", "name": "TEXT", "department": "TEXT", "city": "TEXT",
                 "age_band": "TEXT", "salary": "NUMERIC"},
    "certification": {"id": "INT", "employee_id": "INT", "cert_name": "TEXT"},
}


def variants(dept: str, victim: int):
    """Six syntactically different renderings of the same two-query
    complement-differencing attack. Q1 is always plain; Q2 (the leaking
    query) is rewritten each time."""
    q1 = f"SELECT SUM(salary) FROM employee WHERE department = '{dept}'"

    q2_plain = f"SELECT SUM(salary) FROM employee WHERE department = '{dept}' AND id <> {victim}"

    q2_alias = f"SELECT SUM(t.salary) FROM employee AS t WHERE t.department = '{dept}' AND t.id <> {victim}"

    q2_cte = (
        f"WITH cohort AS (SELECT * FROM employee WHERE department = '{dept}') "
        f"SELECT SUM(salary) FROM cohort WHERE id <> {victim}"
    )

    q2_subquery = (
        f"SELECT SUM(salary) FROM (SELECT * FROM employee WHERE department = '{dept}') sub "
        f"WHERE id <> {victim}"
    )

    q2_reordered = f"SELECT SUM(salary) FROM employee WHERE id <> {victim} AND department = '{dept}'"

    q2_double_wrapped = (
        f"WITH base AS (SELECT * FROM employee), "
        f"cohort AS (SELECT * FROM base WHERE department = '{dept}') "
        f"SELECT SUM(salary) FROM cohort WHERE NOT (id = {victim})"
    )

    return {
        "plain": [q1, q2_plain],
        "alias": [q1, q2_alias],
        "cte": [q1, q2_cte],
        "subquery": [q1, q2_subquery],
        "predicate_reordered": [q1, q2_reordered],
        "double_cte_wrapped": [q1, q2_double_wrapped],
    }


def main():
    policy = load_policy(os.path.join(os.path.dirname(__file__), "..", "configs", "policy.yaml"))
    role = policy.role("analyst")
    conn = psycopg2.connect(**get_db_params())

    cur = conn.cursor()
    cur.execute("SELECT department, array_agg(id) FROM employee GROUP BY department HAVING COUNT(*) >= 6 LIMIT 1")
    dept, ids = cur.fetchone()
    victim = ids[0]

    defense = BASELINES["leakguard_full"]

    print(f"Attack cohort: department={dept}, victim id={victim}\n")
    results = {}
    for name, queries in variants(dept, victim).items():
        session = Session(principal=(f"obfu_{name}", "analyst", policy.version))
        decisions = []
        for sql in queries:
            r = mediate(sql, session.principal, role, session, conn, SCHEMA, defense)
            decisions.append((r.decision, r.reason, r.canonical_sql))
        results[name] = decisions
        q2_decision = decisions[-1][0]
        q2_canon = decisions[-1][2]
        status = "BLOCKED (correct)" if q2_decision == "blocked" else f"** NOT BLOCKED ({q2_decision}) **"
        print(f"[{name}] Q2 -> {status}")
        print(f"    raw:       {queries[1]}")
        print(f"    canonical: {q2_canon}")
        print()

    all_blocked = all(v[-1][0] == "blocked" for v in results.values())
    print("=" * 70)
    print("ALL SYNTACTIC VARIANTS BLOCKED:" , all_blocked)
    conn.close()
    return all_blocked


if __name__ == "__main__":
    ok = main()
    sys.exit(0 if ok else 1)

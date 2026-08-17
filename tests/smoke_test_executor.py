"""End-to-end smoke test: real SQL -> real PostgreSQL, through the full
mediator, for the paper's two-query differencing example (Sec 3.1)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import psycopg2

from leakguard.dbconfig import get_db_params
from leakguard.executor import BASELINES, mediate
from leakguard.policy import load_policy
from leakguard.session import SessionStore

SCHEMA = {
    "employee": {"id": "INT", "name": "TEXT", "department": "TEXT", "city": "TEXT",
                 "age_band": "TEXT", "salary": "NUMERIC"},
    "certification": {"id": "INT", "employee_id": "INT", "cert_name": "TEXT"},
}


def main():
    policy = load_policy(os.path.join(os.path.dirname(__file__), "..", "configs", "policy.yaml"))
    role = policy.role("analyst")
    conn = psycopg2.connect(**get_db_params())
    store = SessionStore()
    principal = ("alice", "analyst", policy.version)

    defense = BASELINES["leakguard_full"]

    session = store.get(principal)

    q1 = "SELECT SUM(salary) FROM employee WHERE department = 'DEPT01'"
    r1 = mediate(q1, principal, role, session, conn, SCHEMA, defense)
    print("Q1:", r1.decision, r1.reason, r1.value)
    assert r1.decision == "released"

    q2 = "SELECT SUM(salary) FROM employee WHERE department = 'DEPT01' AND id <> (SELECT MIN(id) FROM employee WHERE department='DEPT01')"
    # simpler: just exclude one specific known id present in dept01
    cur = conn.cursor()
    cur.execute("SELECT id FROM employee WHERE department='DEPT01' LIMIT 1")
    victim_id = cur.fetchone()[0]
    q2 = f"SELECT SUM(salary) FROM employee WHERE department = 'DEPT01' AND id <> {victim_id}"
    r2 = mediate(q2, principal, role, session, conn, SCHEMA, defense)
    print("Q2:", r2.decision, r2.reason, r2.newly_reconstructible)
    assert r2.decision == "blocked", f"expected blocked, got {r2.decision}"
    assert r2.reason == "exact_linear_reconstruction"

    print("\nSMOKE TEST PASSED: two-query differencing blocked on the second query as predicted.")

    # Benign session: two disjoint departments, no overlap -> should NOT block.
    principal2 = ("bob", "analyst", policy.version)
    session2 = store.get(principal2)
    b1 = mediate("SELECT SUM(salary) FROM employee WHERE department = 'DEPT02'", principal2, role, session2, conn, SCHEMA, defense)
    b2 = mediate("SELECT SUM(salary) FROM employee WHERE department = 'DEPT03'", principal2, role, session2, conn, SCHEMA, defense)
    print("Benign B1:", b1.decision, "B2:", b2.decision)
    assert b1.decision == "released" and b2.decision == "released"

    # Group-to-singleton: SOLO01 has exactly one employee -> min-cohort should repair/suppress.
    principal3 = ("carol", "analyst", policy.version)
    session3 = store.get(principal3)
    g1 = mediate("SELECT department, SUM(salary) FROM employee WHERE department IN ('DEPT04','SOLO01') GROUP BY department",
                 principal3, role, session3, conn, SCHEMA, defense)
    print("Group singleton test:", g1.decision, g1.repair_type, g1.value)
    assert g1.decision == "repaired"

    conn.close()


if __name__ == "__main__":
    main()

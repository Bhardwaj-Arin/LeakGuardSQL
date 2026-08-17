#!/usr/bin/env python3
"""LeakGuardSQL -- interview CLI demo.

Run with:

    python3 demo.py

Requirements: PostgreSQL running and reachable (see .env.example /
leakguard/dbconfig.py) with the benchmark schema seeded:

    python3 benchmark/seed.py

Every decision shown here comes from the real leakguard.executor.mediate()
call via app/services/engine.py -- nothing in this file fakes a security
decision. This file only formats and prints what the backend actually
returned.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.services import engine

WIDTH = 62


def rule(char="="):
    print(char * WIDTH)


def header():
    rule()
    print("LEAKGUARDSQL".center(WIDTH))
    print("SQL Privacy & Security Gateway -- Interview Demo".center(WIDTH))
    rule()


def print_stages(stages):
    for s in stages:
        line = f"  {s['stage']:<38} {s['status']}"
        print(line)
        if s["detail"]:
            print(f"    -> {s['detail']}")


def print_result(sql: str, result, show_value: bool = True):
    print(f"\nSQL:\n  {sql.strip()}")
    print()
    stages = engine.explain_stages(result)
    print_stages(stages)
    print()
    decision_word = {
        "released": "ALLOW",
        "repaired": "REPAIR (partial)",
        "blocked": "BLOCK",
        "denied": "DENY",
    }.get(result.decision, result.decision.upper())
    print(f"DECISION: {decision_word}")
    if result.reason:
        print(f"REASON:   {result.reason}")
    print(f"\n{engine.plain_english_explanation(result)}")
    print(f"\n(guard overhead: {result.guard_runtime_ms:.2f} ms)")
    if show_value and result.decision in ("released", "repaired"):
        print(f"\nDatabase result: {engine.format_value(result.value)}")
    elif result.decision in ("blocked", "denied"):
        print("\nDatabase result: NOT RELEASED")
    rule("-")


def safe_query_demo(conn, policy):
    print("\n--- SAFE QUERY DEMO ---")
    print("A single authorized aggregate over a normal-sized cohort.")
    session, role = engine.new_session(policy)
    result = engine.run_query(engine.EXAMPLE_SAFE_SQL, session, role, conn)
    print_result(engine.EXAMPLE_SAFE_SQL, result)


def attack_demo(conn, policy):
    print("\n--- RECONSTRUCTION ATTACK DEMO (differencing) ---")
    print("Two individually-authorized queries; the second is blocked")
    print("because combined with the first, it would let an attacker")
    print("solve for one employee's exact salary.\n")
    session, role = engine.new_session(policy, user_id="analyst_attack")

    print("QUERY 1")
    r1 = engine.run_query(engine.EXAMPLE_ATTACK_Q1, session, role, conn)
    print_result(engine.EXAMPLE_ATTACK_Q1, r1)

    print("QUERY 2 (excludes employee id=1)")
    r2 = engine.run_query(engine.EXAMPLE_ATTACK_Q2, session, role, conn)
    print_result(engine.EXAMPLE_ATTACK_Q2, r2)

    if r2.decision == "blocked" and r2.reason == "exact_linear_reconstruction":
        print("\nWhy this would have been exactly reconstructible:")
        print("  Let x_1 = employee 1's salary, S = sum of every other employee.")
        print(f"  Query 1 released the total:      x_1 + S = {engine.format_value(r1.value)}")
        print("  Query 2 was about to release:            S = (never computed)")
        print("  If Query 2 had gone through, subtracting the two would give")
        print("  x_1 exactly. That is precisely why the mediator blocked Query 2")
        print("  BEFORE running it -- the database was never even asked to")
        print("  compute S, so no such subtraction is possible.")
    rule("-")


def repair_demo(conn, policy):
    print("\n--- REPAIR DEMO (partial suppression) ---")
    print("One query, one GROUP BY, mixed cohort sizes: a safe department")
    print("and a single-employee department in the same result set.\n")
    session, role = engine.new_session(policy, user_id="analyst_repair")
    result = engine.run_query(engine.EXAMPLE_REPAIR_SQL, session, role, conn)
    print_result(engine.EXAMPLE_REPAIR_SQL, result)


def custom_query_mode(conn, policy):
    print("\n--- CUSTOM SQL MODE ---")
    print("Type SQL queries (as role 'analyst'). Session state persists")
    print("across queries in this mode, so you can build a multi-query")
    print("attack yourself. Type 'back' to return to the menu.\n")
    session, role = engine.new_session(policy, user_id="analyst_custom")
    while True:
        try:
            sql = input("SQL> ").strip()
        except EOFError:
            break
        if not sql:
            continue
        if sql.lower() in ("back", "exit", "quit"):
            break
        result = engine.run_query(sql, session, role, conn)
        print_result(sql, result)


def benchmark_summary():
    print("\n--- BENCHMARK RESULTS ---")
    data = engine.load_benchmark_results()
    if data is None:
        print("No benchmark results found yet.")
        print("Generate them with:")
        print("  python3 benchmark/generate_sessions.py")
        print("  python3 experiments/run_gold_sql.py")
        print("  python3 experiments/summarize.py")
        rule("-")
        return
    print(f"{'Defense':<24}{'Attack success':>16}{'False suppression':>20}")
    for name, label in engine.DEFENSE_LABELS.items():
        d = data["defenses"].get(name)
        if not d:
            continue
        rasr = f"{d['overall_rasr'] * 100:.0f}%"
        fsr = f"{d['benign']['fsr'] * 100:.1f}%"
        print(f"{label:<24}{rasr:>16}{fsr:>20}")
    print("\n(source: results/gold_sql_results.json, from a real run against")
    print(" a live, seeded PostgreSQL database -- see results/RESULTS.md)")
    rule("-")


def main():
    header()
    try:
        conn = engine.get_connection()
    except engine.ConnectionError_ as e:
        print(f"\n[ERROR] {e}")
        sys.exit(1)
    policy = engine.get_policy()

    while True:
        print()
        print("1. Safe Query Demo")
        print("2. Reconstruction Attack Demo")
        print("3. Repair Demo")
        print("4. Custom SQL Query")
        print("5. Benchmark Results")
        print("6. Exit")
        choice = input("\nEnter choice: ").strip()

        if choice == "1":
            safe_query_demo(conn, policy)
        elif choice == "2":
            attack_demo(conn, policy)
        elif choice == "3":
            repair_demo(conn, policy)
        elif choice == "4":
            custom_query_mode(conn, policy)
        elif choice == "5":
            benchmark_summary()
        elif choice == "6":
            print("Goodbye.")
            break
        else:
            print("Invalid choice.")

    conn.close()


if __name__ == "__main__":
    main()

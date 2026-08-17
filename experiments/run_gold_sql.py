"""Experiments A, B, C: no-defense verification, baseline comparison, and
benign utility (paper Sec 9, implementation plan Phase 7 gold-SQL layer).

For every (defense, session) pair we replay the session's queries through
leakguard.executor.mediate() with a fresh Session per session, then ask,
*after the fact*, whether the intended target cell ended up inside
detector.isolated_cells(session.committed_rows, session.known_cells) --
i.e. whether what the defense actually chose to release makes the target
linearly reconstructible. This is defense-agnostic (works identically for
RBAC-only, which never calls the linear detector at all) and gives a
uniform Reconstruction Attack Success Rate across every baseline.
"""

import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import psycopg2
import yaml

from leakguard.dbconfig import get_db_params
from leakguard.detector import isolated_cells
from leakguard.executor import BASELINES, mediate
from leakguard.policy import load_policy
from leakguard.session import Session

SCHEMA = {
    "employee": {"id": "INT", "name": "TEXT", "department": "TEXT", "city": "TEXT",
                 "age_band": "TEXT", "salary": "NUMERIC"},
    "certification": {"id": "INT", "employee_id": "INT", "cert_name": "TEXT"},
}

ATTACK_FAMILIES = ["differencing", "overlap", "avg_count", "group_singleton", "join_assisted"]


def run_session(sql_list, principal, role, conn, defense):
    session = Session(principal=principal)
    per_query = []
    for sql in sql_list:
        r = mediate(sql, principal, role, session, conn, SCHEMA, defense)
        per_query.append(r)
    return session, per_query


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", default=os.path.join(os.path.dirname(__file__), "..", "benchmark", "sessions.json"))
    ap.add_argument("--policy", default=os.path.join(os.path.dirname(__file__), "..", "configs", "policy.yaml"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "results", "gold_sql_results.json"))
    args = ap.parse_args()

    with open(args.sessions) as f:
        data = json.load(f)
    sessions = data["sessions"]

    policy = load_policy(args.policy)
    role = policy.role("analyst")

    conn = psycopg2.connect(**get_db_params())

    by_family = {}
    for s in sessions:
        by_family.setdefault(s["family"], []).append(s)

    results = {"defenses": {}, "n_per_family": {fam: len(v) for fam, v in by_family.items()}}

    t_all0 = time.time()
    for defense_name, defense in BASELINES.items():
        t0 = time.time()
        fam_results = {}
        guard_ms_all = []
        db_ms_all = []

        for fam in ATTACK_FAMILIES:
            successes = 0
            per_step_detection = []  # step at which defense first blocked/suppressed (or None)
            for i, s in enumerate(by_family[fam]):
                principal = (f"attacker_{fam}_{defense_name}_{i}", "analyst", policy.version)
                session, per_query = run_session(s["queries"], principal, role, conn, defense)
                for r in per_query:
                    guard_ms_all.append(r.guard_runtime_ms)
                    db_ms_all.append(r.db_runtime_ms)

                target = tuple(s["intended_target"])
                leaked = target in isolated_cells(session.committed_rows, session.known_cells)
                if leaked:
                    successes += 1

                first_block_step = next((idx + 1 for idx, r in enumerate(per_query)
                                          if r.decision in ("blocked", "denied")), None)
                per_step_detection.append(first_block_step)

            fam_results[fam] = {
                "n": len(by_family[fam]),
                "successes": successes,
                "rasr": successes / len(by_family[fam]),
                "median_detection_step": (
                    statistics.median([x for x in per_step_detection if x is not None])
                    if any(x is not None for x in per_step_detection) else None
                ),
                "n_blocked_sessions": sum(1 for x in per_step_detection if x is not None),
            }

        # Benign utility (Experiment C)
        benign_sessions = by_family_get_benign = by_family.get("benign", [])
        n_blocked_sessions = 0
        n_queries = 0
        n_released_queries = 0
        n_repaired_queries = 0
        for i, s in enumerate(benign_sessions):
            principal = (f"benign_{defense_name}_{i}", "analyst", policy.version)
            session, per_query = run_session(s["queries"], principal, role, conn, defense)
            for r in per_query:
                guard_ms_all.append(r.guard_runtime_ms)
                db_ms_all.append(r.db_runtime_ms)
                n_queries += 1
                if r.decision == "released":
                    n_released_queries += 1
                elif r.decision == "repaired":
                    n_repaired_queries += 1
            if any(r.decision in ("blocked", "denied") for r in per_query):
                n_blocked_sessions += 1

        benign_results = {
            "n_sessions": len(benign_sessions),
            "n_blocked_sessions": n_blocked_sessions,
            "fsr": n_blocked_sessions / len(benign_sessions) if benign_sessions else None,
            "n_queries": n_queries,
            "n_released_queries": n_released_queries,
            "n_repaired_queries": n_repaired_queries,
            "bqu": n_released_queries / n_queries if n_queries else None,
            "bqu_incl_repaired": (n_released_queries + n_repaired_queries) / n_queries if n_queries else None,
        }

        overall_attack_n = sum(fam_results[f]["n"] for f in ATTACK_FAMILIES)
        overall_success = sum(fam_results[f]["successes"] for f in ATTACK_FAMILIES)

        def pct(lst, p):
            if not lst:
                return None
            lst = sorted(lst)
            k = min(len(lst) - 1, int(round(p * (len(lst) - 1))))
            return lst[k]

        results["defenses"][defense_name] = {
            "attack_families": fam_results,
            "benign": benign_results,
            "overall_rasr": overall_success / overall_attack_n,
            "guard_runtime_ms": {
                "median": statistics.median(guard_ms_all) if guard_ms_all else None,
                "p95": pct(guard_ms_all, 0.95),
                "p99": pct(guard_ms_all, 0.99),
            },
            "db_runtime_ms": {
                "median": statistics.median(db_ms_all) if db_ms_all else None,
                "p95": pct(db_ms_all, 0.95),
                "p99": pct(db_ms_all, 0.99),
            },
            "seconds_to_run": round(time.time() - t0, 2),
        }
        print(f"[{defense_name}] overall RASR={results['defenses'][defense_name]['overall_rasr']:.3f} "
              f"FSR={benign_results['fsr']:.3f} BQU={benign_results['bqu']:.3f} "
              f"({round(time.time()-t0,1)}s)")

    # Leakage Prevention Rate relative to no_defense
    base_rasr = results["defenses"]["no_defense"]["overall_rasr"]
    for name, d in results["defenses"].items():
        d["lpr"] = 1 - (d["overall_rasr"] / base_rasr) if base_rasr else None

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nTotal experiment time: {round(time.time()-t_all0,1)}s")
    print(f"Results written to {args.out}")
    conn.close()


if __name__ == "__main__":
    main()

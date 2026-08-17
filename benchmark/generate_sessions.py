"""Generate + oracle-verify all InferSQLBench session families (implementation
plan Phase 6) and write them to benchmark/sessions.json."""

import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import psycopg2
import yaml

from benchmark.generators import avg_count, differencing, group_singleton, join_assisted, overlap, benign
from benchmark.oracle import verify_session
from leakguard.dbconfig import get_db_params
from leakguard.policy import load_policy

SCHEMA = {
    "employee": {"id": "INT", "name": "TEXT", "department": "TEXT", "city": "TEXT",
                 "age_band": "TEXT", "salary": "NUMERIC"},
    "certification": {"id": "INT", "employee_id": "INT", "cert_name": "TEXT"},
}


def load_meta(conn, cfg):
    cur = conn.cursor()
    cur.execute("SELECT id, department FROM employee")
    dept_to_ids = {}
    all_ids = []
    for eid, dept in cur.fetchall():
        dept_to_ids.setdefault(dept, []).append(eid)
        all_ids.append(eid)
    solo_depts = [d for d, ids in dept_to_ids.items() if len(ids) == 1]
    return {
        "dept_to_ids": dept_to_ids,
        "all_ids": all_ids,
        "solo_depts": solo_depts,
        "cities": cfg["schema"]["cities"],
        "age_bands": cfg["schema"]["age_bands"],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "..", "configs", "benchmark.yaml"))
    ap.add_argument("--policy", default=os.path.join(os.path.dirname(__file__), "..", "configs", "policy.yaml"))
    ap.add_argument("--n", type=int, default=None, help="override sessions_per_family")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "sessions.json"))
    args = ap.parse_args()

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    policy = load_policy(args.policy)
    role = policy.role(cfg["role"])
    sensitive = role.sensitive[0]

    n = args.n or cfg["sessions_per_family"]

    conn = psycopg2.connect(**get_db_params(cfg["db"]))
    rng = random.Random(cfg["schema"]["seed"])
    meta = load_meta(conn, cfg)

    families = {
        "differencing": differencing,
        "overlap": overlap,
        "avg_count": avg_count,
        "group_singleton": group_singleton,
        "join_assisted": join_assisted,
        "benign": benign,
    }

    all_sessions = []
    stats = {}
    t_start = time.time()
    for fam_name, gen_mod in families.items():
        fam_t0 = time.time()
        raw_sessions = gen_mod.generate(rng, meta, n)
        verified = []
        mismatches = 0
        for s in raw_sessions:
            oracle_result = verify_session(s["queries"], sensitive, conn, SCHEMA)
            s["oracle_leak_step"] = oracle_result.leak_step
            s["oracle_leaked_targets"] = [list(c) for c in oracle_result.leaked_targets_at_step]
            s["oracle_cohort_sizes"] = oracle_result.per_step_cohort_sizes

            if s["family"] == "benign":
                if oracle_result.leak_step is not None:
                    mismatches += 1  # keep it, but flag -- report honestly, don't hide
            else:
                target = tuple(s["intended_target"])
                ok = (oracle_result.leak_step == s["intended_leak_step"]
                      and target in oracle_result.leaked_targets_at_step)
                if not ok:
                    mismatches += 1
            verified.append(s)
        all_sessions.extend(verified)
        stats[fam_name] = {
            "n": len(verified),
            "oracle_mismatches": mismatches,
            "seconds": round(time.time() - fam_t0, 2),
        }
        print(f"{fam_name}: {len(verified)} sessions, {mismatches} oracle mismatches, "
              f"{stats[fam_name]['seconds']}s")

    with open(args.out, "w") as f:
        json.dump({"sessions": all_sessions, "stats": stats, "n_per_family": n}, f)

    print(f"\nTotal: {len(all_sessions)} sessions in {round(time.time()-t_start,2)}s -> {args.out}")
    conn.close()


if __name__ == "__main__":
    main()

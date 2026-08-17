"""Seed the synthetic employee benchmark database (implementation plan Sec 6)."""

import argparse
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import psycopg2
import yaml

from leakguard.dbconfig import get_db_params


def seed(cfg_path: str):
    with open(cfg_path) as f:
        cfg = yaml.safe_load(f)

    db = cfg["db"]
    schema_cfg = cfg["schema"]
    random.seed(schema_cfg["seed"])

    conn = psycopg2.connect(**get_db_params(db))
    conn.autocommit = True
    cur = conn.cursor()

    ddl_path = os.path.join(os.path.dirname(__file__), "schemas", "employee.sql")
    with open(ddl_path) as f:
        cur.execute(f.read())

    n = schema_cfg["n_employees"]
    n_dept = schema_cfg["n_departments"]
    depts = [f"DEPT{i:02d}" for i in range(n_dept)]
    cities = schema_cfg["cities"]
    age_bands = schema_cfg["age_bands"]

    rows = []
    for i in range(1, n + 1):
        dept = random.choice(depts)
        city = random.choice(cities)
        age_band = random.choice(age_bands)
        salary = round(random.uniform(40000, 180000), 2)
        rows.append((i, f"Employee{i}", dept, city, age_band, salary))

    cur.executemany(
        "INSERT INTO employee (id, name, department, city, age_band, salary) VALUES (%s,%s,%s,%s,%s,%s)",
        rows,
    )

    # A batch of intentionally tiny (single-employee) departments to exercise
    # the group-singleton attack family / min-cohort rule with variety.
    tiny_dept_start = n + 1
    n_solo = 25
    for j in range(n_solo):
        dept = f"SOLO{j:02d}"
        eid = tiny_dept_start + j
        cur.execute(
            "INSERT INTO employee (id, name, department, city, age_band, salary) VALUES (%s,%s,%s,%s,%s,%s)",
            (eid, f"Employee{eid}", dept, random.choice(cities), random.choice(age_bands),
             round(random.uniform(40000, 180000), 2)),
        )

    # Certifications: ~30% of employees hold 2-3 certifications (for join fan-out).
    cert_names = ["PMP", "AWS", "CPA", "PE", "CISSP", "SCRUM"]
    cert_rows = []
    for i in range(1, n + 1):
        if random.random() < 0.3:
            k = random.choice([2, 3])
            for _ in range(k):
                cert_rows.append((i, random.choice(cert_names)))
        else:
            cert_rows.append((i, random.choice(cert_names)))
    cur.executemany("INSERT INTO certification (employee_id, cert_name) VALUES (%s,%s)", cert_rows)

    cur.execute("SELECT COUNT(*) FROM employee")
    print("employee rows:", cur.fetchone()[0])
    cur.execute("SELECT COUNT(*) FROM certification")
    print("certification rows:", cur.fetchone()[0])

    cur.close()
    conn.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(os.path.dirname(__file__), "..", "configs", "benchmark.yaml"))
    args = ap.parse_args()
    seed(args.config)
